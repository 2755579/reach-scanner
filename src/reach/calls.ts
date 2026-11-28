import fs from 'node:fs/promises';
import path from 'node:path';
import ts from 'typescript';
import { listSourceFiles, toPackageName } from '../graph/imports.js';
import type { FunctionReachability } from '../types.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;

interface Binding {
  kind: 'named' | 'default' | 'namespace' | 'instance';
  pkg: string;
  name?: string;
}

export interface AppCallInfo {
  calls: Map<string, Set<string>>;
  evidence: Map<string, string[]>;
  dynamic: Set<string>;
  imported: Set<string>;
}

export interface CallAnalysis {
  functionReachability: FunctionReachability;
  matchedSymbols: string[];
  evidence: string[];
}

function scriptKind(file: string): ts.ScriptKind {
  const ext = path.extname(file);
  if (ext === '.tsx') return ts.ScriptKind.TSX;
  if (ext === '.ts') return ts.ScriptKind.TS;
  if (ext === '.jsx') return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

function collectImportBindings(
  sourceFile: ts.SourceFile,
  packageFilter: Set<string> | null,
  bindings: Map<string, Binding>,
): void {
  for (const statement of sourceFile.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;

    const pkg = toPackageName(statement.moduleSpecifier.text);
    if (!pkg || (packageFilter && !packageFilter.has(pkg))) continue;

    const clause = statement.importClause;
    if (!clause) continue;

    if (clause.name) bindings.set(clause.name.text, { kind: 'default', pkg });

    const named = clause.namedBindings;
    if (!named) continue;

    if (ts.isNamespaceImport(named)) {
      bindings.set(named.name.text, { kind: 'namespace', pkg });
      continue;
    }

    for (const element of named.elements) {
      const importedName = (element.propertyName ?? element.name).text;
      bindings.set(element.name.text, { kind: 'named', pkg, name: importedName });
    }
  }
}

function collectRequireBindings(
  sourceFile: ts.SourceFile,
  packageFilter: Set<string> | null,
  bindings: Map<string, Binding>,
): void {
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const initializer = node.initializer;

      if (
        ts.isCallExpression(initializer) &&
        ts.isIdentifier(initializer.expression) &&
        initializer.expression.text === 'require' &&
        initializer.arguments.length === 1 &&
        ts.isStringLiteral(initializer.arguments[0])
      ) {
        const pkg = toPackageName(initializer.arguments[0].text);
        if (pkg && (!packageFilter || packageFilter.has(pkg))) {
          if (ts.isIdentifier(node.name)) {
            bindings.set(node.name.text, { kind: 'namespace', pkg });
          } else if (ts.isObjectBindingPattern(node.name)) {
            for (const element of node.name.elements) {
              if (!ts.isIdentifier(element.name)) continue;
              const importedName =
                element.propertyName && ts.isIdentifier(element.propertyName)
                  ? element.propertyName.text
                  : element.name.text;
              bindings.set(element.name.text, { kind: 'named', pkg, name: importedName });
            }
          }
        }
      }

      if (
        ts.isPropertyAccessExpression(initializer) &&
        ts.isCallExpression(initializer.expression) &&
        ts.isIdentifier(initializer.expression.expression) &&
        initializer.expression.expression.text === 'require' &&
        initializer.expression.arguments.length === 1 &&
        ts.isStringLiteral(initializer.expression.arguments[0]) &&
        ts.isIdentifier(node.name)
      ) {
        const pkg = toPackageName(initializer.expression.arguments[0].text);
        if (pkg && (!packageFilter || packageFilter.has(pkg))) {
          bindings.set(node.name.text, { kind: 'named', pkg, name: initializer.name.text });
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
}

function resolveCall(
  node: ts.CallExpression,
  bindings: Map<string, Binding>,
  depth = 0,
): { pkg?: string; symbol?: string; dynamic: boolean } {
  if (depth > 3) return { dynamic: false };
  const callee = node.expression;

  if (ts.isIdentifier(callee)) {
    const binding = bindings.get(callee.text);
    if (!binding) return { dynamic: false };
    if (binding.kind === 'named') return { pkg: binding.pkg, symbol: binding.name, dynamic: false };
    return { pkg: binding.pkg, symbol: 'default', dynamic: false };
  }

  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
    const binding = bindings.get(callee.expression.text);
    if (binding) return { pkg: binding.pkg, symbol: callee.name.text, dynamic: false };
    return { dynamic: false };
  }

  // express().get(...) — resolve through a factory call.
  if (ts.isPropertyAccessExpression(callee) && ts.isCallExpression(callee.expression)) {
    const inner = resolveCall(callee.expression, bindings, depth + 1);
    if (inner.pkg) return { pkg: inner.pkg, symbol: callee.name.text, dynamic: false };
    return { dynamic: false };
  }

  if (ts.isElementAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
    const binding = bindings.get(callee.expression.text);
    if (!binding) return { dynamic: false };

    const argument = callee.argumentExpression;
    if (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument)) {
      return { pkg: binding.pkg, symbol: argument.text, dynamic: false };
    }
    return { pkg: binding.pkg, dynamic: true };
  }

  return { dynamic: false };
}

/**
 * Track objects created from a package, e.g. `const app = express()` or
 * `const router = new Router()`. Method calls on those objects are then
 * attributed to the package (`app.get` -> `express.get`), which is required to
 * follow framework-style dispatch into transitive packages.
 */
function collectInstanceBindings(
  sourceFile: ts.SourceFile,
  bindings: Map<string, Binding>,
): void {
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const initializer = node.initializer;

      let resolved: { pkg?: string; symbol?: string; dynamic: boolean } | null = null;
      if (ts.isNewExpression(initializer)) {
        const callee = initializer.expression;
        if (ts.isIdentifier(callee)) {
          const binding = bindings.get(callee.text);
          if (binding) resolved = { pkg: binding.pkg, symbol: 'default', dynamic: false };
        } else if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
          const binding = bindings.get(callee.expression.text);
          if (binding) resolved = { pkg: binding.pkg, symbol: callee.name.text, dynamic: false };
        }
      } else if (ts.isCallExpression(initializer)) {
        resolved = resolveCall(initializer, bindings);
      }

      if (resolved?.pkg) {
        bindings.set(node.name.text, { kind: 'instance', pkg: resolved.pkg });
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
}

export async function collectAppCalls(
  projectPath: string,
  packageFilter?: Set<string>,
): Promise<AppCallInfo> {
  const calls = new Map<string, Set<string>>();
  const evidence = new Map<string, string[]>();
  const dynamic = new Set<string>();
  const imported = new Set<string>();
  const { files } = await listSourceFiles(projectPath);
  const filter = packageFilter ?? null;

  const addCall = (pkg: string, symbol: string, where: string): void => {
    if (!calls.has(pkg)) calls.set(pkg, new Set());
    calls.get(pkg)!.add(symbol);
    if (!evidence.has(pkg)) evidence.set(pkg, []);
    evidence.get(pkg)!.push(`${where} calls ${pkg}.${symbol}()`);
  };

  for (const file of files) {
    const stat = await fs.stat(file);
    if (stat.size > MAX_FILE_BYTES) continue;

    const relative = path.relative(projectPath, file).replace(/\\/g, '/');
    const source = await fs.readFile(file, 'utf8');
    const sourceFile = ts.createSourceFile(relative, source, ts.ScriptTarget.Latest, true, scriptKind(file));

    const bindings = new Map<string, Binding>();
    collectImportBindings(sourceFile, filter, bindings);
    collectRequireBindings(sourceFile, filter, bindings);
    if (bindings.size === 0) continue;
    collectInstanceBindings(sourceFile, bindings);

    for (const binding of bindings.values()) imported.add(binding.pkg);

    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const resolved = resolveCall(node, bindings);
        if (resolved.dynamic && resolved.pkg) dynamic.add(resolved.pkg);
        if (resolved.pkg && resolved.symbol) {
          const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
          addCall(resolved.pkg, resolved.symbol, `${relative}:${line}`);
        }
      }
      ts.forEachChild(node, visit);
    };

    visit(sourceFile);
  }

  return { calls, evidence, dynamic, imported };
}

export function analyzeCollectedCalls(
  info: AppCallInfo,
  packageName: string,
  symbols: string[],
): CallAnalysis {
  if (symbols.length === 0) {
    return { functionReachability: 'unknown', matchedSymbols: [], evidence: [] };
  }

  const called = info.calls.get(packageName) ?? new Set<string>();
  const matched = symbols.filter((symbol) => called.has(symbol));

  if (matched.length > 0) {
    return {
      functionReachability: 'reachable_function',
      matchedSymbols: matched,
      evidence: (info.evidence.get(packageName) ?? []).slice(0, 10),
    };
  }

  if (info.dynamic.has(packageName)) {
    return { functionReachability: 'unknown', matchedSymbols: [], evidence: [] };
  }

  if (info.imported.has(packageName) && called.size === 0) {
    return { functionReachability: 'not_called', matchedSymbols: [], evidence: [] };
  }

  return { functionReachability: 'unknown', matchedSymbols: [], evidence: [] };
}

export async function analyzeCalls(
  projectPath: string,
  packageName: string,
  symbols: string[],
): Promise<CallAnalysis> {
  const info = await collectAppCalls(projectPath, new Set([packageName]));
  return analyzeCollectedCalls(info, packageName, symbols);
}
