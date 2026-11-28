import fs from 'node:fs/promises';
import path from 'node:path';
import ts from 'typescript';
import { toPackageName } from '../graph/imports.js';

const MAX_FILES = 500;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_PACKAGES = 100;
const SOURCE_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.ts', '.tsx', '.jsx']);
const SKIP_DIRS = new Set(['node_modules', '.git', 'test', 'tests', '__tests__', 'spec', 'dist', 'build']);
const IGNORED_CALLEES = new Set([
  'require',
  'console',
  'Object',
  'Array',
  'JSON',
  'Math',
  'Promise',
  'String',
  'Number',
  'Boolean',
  'RegExp',
  'Error',
  'parseInt',
  'parseFloat',
  'setTimeout',
  'setInterval',
  'Buffer',
]);

interface Binding {
  kind: 'package' | 'local';
  pkg?: string;
  file?: string;
  name?: string;
}

interface CallTarget {
  kind: 'local' | 'package' | 'dynamic';
  file?: string;
  symbol?: string;
  pkg?: string;
}

interface FunctionNode {
  id: string;
  name: string;
  file: string;
  calls: CallTarget[];
}

export interface PackageGraph {
  pkg: string;
  functions: Map<string, FunctionNode>;
  fileExports: Map<string, Map<string, CallTarget[]>>;
  exports: Map<string, CallTarget[]>;
  moduleCalls: CallTarget[];
  dynamic: boolean;
}

export interface CrossPackageResult {
  reachable: boolean;
  unknown: boolean;
  evidence: string[];
}

function scriptKind(file: string): ts.ScriptKind {
  const ext = path.extname(file);
  if (ext === '.tsx') return ts.ScriptKind.TSX;
  if (ext === '.ts') return ts.ScriptKind.TS;
  if (ext === '.jsx') return ts.ScriptKind.JSX;
  return ts.ScriptKind.JS;
}

async function resolveRelativeFile(baseDir: string, specifier: string): Promise<string | null> {
  const target = path.resolve(baseDir, specifier);
  const candidates = [
    target,
    `${target}.js`,
    `${target}.mjs`,
    `${target}.cjs`,
    `${target}.json`,
    path.join(target, 'index.js'),
    path.join(target, 'index.mjs'),
    path.join(target, 'index.cjs'),
  ];

  for (const candidate of candidates) {
    try {
      const stat = await fs.stat(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // Try next candidate.
    }
  }
  return null;
}

async function listFiles(dir: string, files: string[]): Promise<void> {
  if (files.length >= MAX_FILES) return;

  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (files.length >= MAX_FILES) break;
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) await listFiles(path.join(dir, entry.name), files);
      continue;
    }
    if (!entry.isFile()) continue;

    const ext = path.extname(entry.name);
    if (!SOURCE_EXTENSIONS.has(ext) || entry.name.endsWith('.min.js')) continue;
    files.push(path.join(dir, entry.name));
  }
}

function collectBindings(
  sourceFile: ts.SourceFile,
  file: string,
  packageDir: string,
): Map<string, Binding> {
  const bindings = new Map<string, Binding>();

  for (const statement of sourceFile.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;

    const specifier = statement.moduleSpecifier.text;
    const pkg = specifier.startsWith('.') ? null : toPackageName(specifier);
    const targetFile = specifier.startsWith('.')
      ? path.relative(packageDir, path.resolve(path.dirname(file), specifier)).replace(/\\/g, '/')
      : null;

    const add = (local: string, imported: string): void => {
      const binding: Binding = pkg
        ? { kind: 'package', pkg, name: imported }
        : { kind: 'local', file: targetFile ?? '', name: imported };
      bindings.set(local, binding);
    };

    const clause = statement.importClause;
    if (!clause) continue;
    if (clause.name) add(clause.name.text, 'default');

    const named = clause.namedBindings;
    if (!named) continue;
    if (ts.isNamespaceImport(named)) {
      add(named.name.text, '*');
      continue;
    }
    for (const element of named.elements) {
      add(element.name.text, (element.propertyName ?? element.name).text);
    }
  }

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
        const specifier = initializer.arguments[0].text;
        const pkg = specifier.startsWith('.') ? null : toPackageName(specifier);
        const targetFile = specifier.startsWith('.')
          ? path.relative(packageDir, path.resolve(path.dirname(file), specifier)).replace(/\\/g, '/')
          : null;

        if (ts.isIdentifier(node.name)) {
          bindings.set(node.name.text, pkg ? { kind: 'package', pkg, name: '*' } : { kind: 'local', file: targetFile ?? '', name: 'default' });
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const element of node.name.elements) {
            if (!ts.isIdentifier(element.name)) continue;
            const imported =
              element.propertyName && ts.isIdentifier(element.propertyName)
                ? element.propertyName.text
                : element.name.text;
            bindings.set(
              element.name.text,
              pkg ? { kind: 'package', pkg, name: imported } : { kind: 'local', file: targetFile ?? '', name: imported },
            );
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
        const specifier = initializer.expression.arguments[0].text;
        const pkg = specifier.startsWith('.') ? null : toPackageName(specifier);
        const targetFile = specifier.startsWith('.')
          ? path.relative(packageDir, path.resolve(path.dirname(file), specifier)).replace(/\\/g, '/')
          : null;
        bindings.set(
          node.name.text,
          pkg ? { kind: 'package', pkg, name: initializer.name.text } : { kind: 'local', file: targetFile ?? '', name: initializer.name.text },
        );
      }

      if (
        ts.isPropertyAccessExpression(initializer) &&
        ts.isIdentifier(initializer.expression) &&
        ts.isIdentifier(node.name)
      ) {
        const base = bindings.get(initializer.expression.text);
        if (base) bindings.set(node.name.text, { ...base, name: initializer.name.text });
      }

      if (ts.isIdentifier(initializer) && ts.isIdentifier(node.name)) {
        const base = bindings.get(initializer.text);
        if (base) bindings.set(node.name.text, base);
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return bindings;
}

function resolveCallee(
  callee: ts.Expression,
  bindings: Map<string, Binding>,
  localNames: Set<string>,
  file: string,
): CallTarget {
  if (ts.isIdentifier(callee)) {
    if (IGNORED_CALLEES.has(callee.text)) return { kind: 'dynamic' };
    if (localNames.has(callee.text)) return { kind: 'local', file, symbol: callee.text };

    const binding = bindings.get(callee.text);
    if (!binding) return { kind: 'dynamic' };
    if (binding.kind === 'package') {
      return { kind: 'package', pkg: binding.pkg, symbol: binding.name === '*' ? 'default' : binding.name };
    }
    return { kind: 'local', file: binding.file, symbol: binding.name === '*' ? 'default' : binding.name };
  }

  if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
    const binding = bindings.get(callee.expression.text);
    if (!binding) return { kind: 'dynamic' };
    if (binding.kind === 'package') {
      return { kind: 'package', pkg: binding.pkg, symbol: callee.name.text };
    }
    return { kind: 'local', file: binding.file, symbol: callee.name.text };
  }

  if (ts.isElementAccessExpression(callee) && ts.isIdentifier(callee.expression)) {
    const binding = bindings.get(callee.expression.text);
    if (!binding) return { kind: 'dynamic' };

    const argument = callee.argumentExpression;
    if (ts.isStringLiteral(argument) || ts.isNoSubstitutionTemplateLiteral(argument)) {
      if (binding.kind === 'package') {
        return { kind: 'package', pkg: binding.pkg, symbol: argument.text };
      }
      return { kind: 'local', file: binding.file, symbol: argument.text };
    }
    return { kind: 'dynamic' };
  }

  return { kind: 'dynamic' };
}

function isFunctionLike(node: ts.Node): boolean {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node)
  );
}

function collectCalls(
  node: ts.Node,
  bindings: Map<string, Binding>,
  localNames: Set<string>,
  file: string,
  stopAtFunctions = false,
): CallTarget[] {
  const calls = new Map<string, CallTarget>();

  const visit = (child: ts.Node): void => {
    if (stopAtFunctions && child !== node && isFunctionLike(child)) return;
    if (ts.isCallExpression(child)) {
      const target = resolveCallee(child.expression, bindings, localNames, file);
      if (target.kind !== 'dynamic') {
        const key = `${target.kind}:${target.pkg ?? target.file}:${target.symbol}`;
        calls.set(key, target);
      } else if (
        ts.isElementAccessExpression(child.expression) ||
        (ts.isIdentifier(child.expression) && child.expression.text === 'eval')
      ) {
        calls.set('dynamic', { kind: 'dynamic' });
      }
    }
    ts.forEachChild(child, visit);
  };

  visit(node);
  return [...calls.values()];
}

function collectLocalNames(sourceFile: ts.SourceFile): Set<string> {
  const names = new Set<string>();

  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name) names.add(node.name.text);
    if (
      ts.isVariableDeclaration(node) &&
      node.name &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      names.add(node.name.getText(sourceFile));
    }
    if (ts.isMethodDeclaration(node) && node.name) names.add(node.name.getText(sourceFile));
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return names;
}

function collectModuleCalls(
  sourceFile: ts.SourceFile,
  bindings: Map<string, Binding>,
  localNames: Set<string>,
  file: string,
): CallTarget[] {
  const calls: CallTarget[] = [];
  for (const statement of sourceFile.statements) {
    if (
      ts.isFunctionDeclaration(statement) ||
      ts.isClassDeclaration(statement) ||
      ts.isImportDeclaration(statement) ||
      ts.isExportDeclaration(statement)
    ) {
      continue;
    }
    calls.push(...collectCalls(statement, bindings, localNames, file, true));
  }
  return calls;
}

function resolveRequireTarget(
  expression: ts.Expression,
  packageDir: string,
  file: string,
): CallTarget | null {
  if (!ts.isCallExpression(expression)) return null;
  if (!ts.isIdentifier(expression.expression) || expression.expression.text !== 'require') return null;
  if (expression.arguments.length !== 1 || !ts.isStringLiteral(expression.arguments[0])) return null;

  const specifier = expression.arguments[0].text;
  if (specifier.startsWith('.')) {
    const absolute = path.resolve(packageDir, path.dirname(file), specifier);
    return {
      kind: 'local',
      file: path.relative(packageDir, absolute).replace(/\\/g, '/'),
      symbol: 'default',
    };
  }

  const pkg = toPackageName(specifier);
  return pkg ? { kind: 'package', pkg, symbol: 'default' } : null;
}

function resolveExpression(
  expression: ts.Expression,
  bindings: Map<string, Binding>,
  localNames: Set<string>,
  packageDir: string,
  file: string,
): CallTarget[] {
  if (ts.isIdentifier(expression)) {
    if (localNames.has(expression.text)) return [{ kind: 'local', file, symbol: expression.text }];
    const binding = bindings.get(expression.text);
    if (binding?.kind === 'package') {
      return [{ kind: 'package', pkg: binding.pkg, symbol: binding.name === '*' ? 'default' : binding.name }];
    }
    if (binding?.kind === 'local') {
      return [{ kind: 'local', file: binding.file, symbol: binding.name === '*' ? 'default' : binding.name }];
    }
    return [{ kind: 'dynamic' }];
  }

  if (ts.isArrowFunction(expression) || ts.isFunctionExpression(expression)) {
    return [{ kind: 'local', file, symbol: `<anonymous@${expression.pos}>` }];
  }

  const requireTarget = resolveRequireTarget(expression, packageDir, file);

  if (requireTarget) return [requireTarget];

  if (ts.isPropertyAccessExpression(expression) && ts.isIdentifier(expression.expression)) {
    const binding = bindings.get(expression.expression.text);
    if (binding?.kind === 'package') {
      return [{ kind: 'package', pkg: binding.pkg, symbol: expression.name.text }];
    }
    if (binding?.kind === 'local') {
      return [{ kind: 'local', file: binding.file, symbol: expression.name.text }];
    }
  }

  return [{ kind: 'dynamic' }];
}

function processFile(
  graph: PackageGraph,
  packageDir: string,
  absoluteFile: string,
  source: string,
): void {
  const file = path.relative(packageDir, absoluteFile).replace(/\\/g, '/');
  const sourceFile = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, scriptKind(absoluteFile));
  const bindings = collectBindings(sourceFile, absoluteFile, packageDir);
  const localNames = collectLocalNames(sourceFile);
  const fileExports = new Map<string, CallTarget[]>();

  const addFunction = (name: string, body: ts.Node): void => {
    let id = `${file}#${name}`;
    if (graph.functions.has(id)) id = `${file}#${name}@${body.pos}`;
    graph.functions.set(id, {
      id,
      name,
      file,
      calls: collectCalls(body, bindings, localNames, file),
    });
  };

  const exportValue = (name: string, value: ts.Expression): CallTarget[] => {
    if (ts.isFunctionExpression(value) || ts.isArrowFunction(value)) {
      addFunction(name, value);
      return [{ kind: 'local', file, symbol: name }];
    }
    return resolveExpression(value, bindings, localNames, packageDir, file);
  };

  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      addFunction(node.name.text, node.body);
    } else if (
      ts.isVariableDeclaration(node) &&
      node.name &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      addFunction(node.name.getText(sourceFile), node.initializer);
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  for (const statement of sourceFile.statements) {
    if (ts.isExportAssignment(statement)) {
      fileExports.set('default', exportValue('default', statement.expression));
      continue;
    }

    if (ts.isExportDeclaration(statement) && statement.exportClause && ts.isNamedExports(statement.exportClause)) {
      for (const element of statement.exportClause.elements) {
        const exportedName = element.name.text;
        if (!statement.moduleSpecifier) {
          const localName = (element.propertyName ?? element.name).text;
          fileExports.set(exportedName, [{ kind: 'local', file, symbol: localName }]);
        } else if (ts.isStringLiteral(statement.moduleSpecifier)) {
          const specifier = statement.moduleSpecifier.text;
          if (specifier.startsWith('.')) {
            fileExports.set(exportedName, [
              {
                kind: 'local',
                file: path.relative(packageDir, path.resolve(path.dirname(absoluteFile), specifier)).replace(/\\/g, '/'),
                symbol: (element.propertyName ?? element.name).text,
              },
            ]);
          } else {
            const pkg = toPackageName(specifier);
            if (pkg) {
              fileExports.set(exportedName, [
                { kind: 'package', pkg, symbol: (element.propertyName ?? element.name).text },
              ]);
            }
          }
        }
      }
      continue;
    }

    if (
      ts.isFunctionDeclaration(statement) &&
      statement.name &&
      statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.DefaultKeyword)
    ) {
      fileExports.set('default', [{ kind: 'local', file, symbol: statement.name.text }]);
      continue;
    }

    if (
      ts.isFunctionDeclaration(statement) &&
      statement.name &&
      statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)
    ) {
      fileExports.set(statement.name.text, [{ kind: 'local', file, symbol: statement.name.text }]);
      continue;
    }

    if (
      ts.isVariableStatement(statement) &&
      statement.modifiers?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword)
    ) {
      for (const declaration of statement.declarationList.declarations) {
        if (ts.isIdentifier(declaration.name)) {
          fileExports.set(declaration.name.text, [{ kind: 'local', file, symbol: declaration.name.text }]);
        }
      }
      continue;
    }

    const visitAssignments = (node: ts.Node): void => {
      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const left = node.left;
        if (ts.isPropertyAccessExpression(left)) {
          const container = left.expression;
          const isNamedExport =
            (ts.isIdentifier(container) && container.text === 'exports') ||
            (ts.isPropertyAccessExpression(container) &&
              ts.isIdentifier(container.expression) &&
              container.expression.text === 'module' &&
              container.name.text === 'exports');

          const isModuleExports =
            ts.isIdentifier(container) && container.text === 'module' && left.name.text === 'exports';

          if (isNamedExport) {
            fileExports.set(left.name.text, exportValue(left.name.text, node.right));
          } else if (isModuleExports) {
            const right = node.right;
            if (ts.isObjectLiteralExpression(right)) {
              for (const property of right.properties) {
                if (!ts.isShorthandPropertyAssignment(property) && !ts.isPropertyAssignment(property)) continue;
                const name = property.name.getText(sourceFile);
                const value = ts.isShorthandPropertyAssignment(property) ? property.name : property.initializer;
                fileExports.set(name, exportValue(name, value));
              }
            } else {
              fileExports.set('default', exportValue('default', right));
            }
          }
        }
      }
      ts.forEachChild(node, visitAssignments);
    };
    visitAssignments(statement);
  }

  graph.fileExports.set(file, fileExports);
  graph.moduleCalls.push(...collectModuleCalls(sourceFile, bindings, localNames, file));
  if (fileExports.size === 0) graph.dynamic = graph.dynamic || false;
}

export async function buildPackageGraph(pkg: string, dir: string): Promise<PackageGraph> {
  const graph: PackageGraph = {
    pkg,
    functions: new Map(),
    fileExports: new Map(),
    exports: new Map(),
    moduleCalls: [],
    dynamic: false,
  };

  const files: string[] = [];
  await listFiles(dir, files);

  for (const absoluteFile of files) {
    const stat = await fs.stat(absoluteFile);
    if (stat.size > MAX_FILE_BYTES) continue;
    const source = await fs.readFile(absoluteFile, 'utf8');
    processFile(graph, dir, absoluteFile, source);
  }

  const pkgJson = await fs
    .readFile(path.join(dir, 'package.json'), 'utf8')
    .then((raw) => JSON.parse(raw) as Record<string, unknown>)
    .catch(() => null);

  let entry = 'index.js';
  if (pkgJson) {
    const exportsField = pkgJson.exports;
    if (typeof exportsField === 'string') entry = exportsField;
    else if (exportsField && typeof exportsField === 'object') {
      const root = (exportsField as Record<string, unknown>)['.'];
      if (typeof root === 'string') entry = root;
      else if (root && typeof root === 'object') {
        const conditions = root as Record<string, unknown>;
        const candidate = conditions.import ?? conditions.require ?? conditions.default;
        if (typeof candidate === 'string') entry = candidate;
      }
    }
    if (entry === 'index.js' && typeof pkgJson.module === 'string') entry = pkgJson.module;
    if (entry === 'index.js' && typeof pkgJson.main === 'string') entry = pkgJson.main;
  }

  const entryKey = path.relative(dir, path.resolve(dir, entry)).replace(/\\/g, '/');
  const entryExports = findFileExports(graph, entryKey) ?? new Map<string, CallTarget[]>();
  graph.exports = new Map(entryExports);

  return graph;
}

function findFileExports(graph: PackageGraph, file: string): Map<string, CallTarget[]> | undefined {
  return (
    graph.fileExports.get(file) ??
    graph.fileExports.get(`${file}.js`) ??
    graph.fileExports.get(`${file}.mjs`) ??
    graph.fileExports.get(`${file}.cjs`) ??
    graph.fileExports.get(`${file}/index.js`) ??
    graph.fileExports.get(`${file}/index.mjs`)
  );
}

async function resolveLocalNodes(
  graph: PackageGraph,
  target: CallTarget,
  depth: number,
  unknown: { value: boolean },
): Promise<string[]> {
  if (depth <= 0) {
    unknown.value = true;
    return [];
  }
  if (target.kind === 'dynamic') {
    unknown.value = true;
    return [];
  }
  if (target.kind !== 'local' || !target.file || !target.symbol) return [];

  const direct = graph.functions.get(`${target.file}#${target.symbol}`);
  if (direct) return [direct.id];

  const nested = findFileExports(graph, target.file)?.get(target.symbol);
  if (!nested) {
    unknown.value = true;
    return [];
  }

  const nodes: string[] = [];
  for (const child of nested) {
    nodes.push(...(await resolveLocalNodes(graph, child, depth - 1, unknown)));
  }
  return nodes;
}

export async function analyzeCrossPackage(
  appCalls: Map<string, Set<string>>,
  targetPkg: string,
  targetSymbols: Set<string>,
  resolveDir: (pkg: string) => Promise<string | null>,
  graphCache: Map<string, PackageGraph | null> = new Map(),
): Promise<CrossPackageResult> {
  const visited = new Set<string>();
  const queue: Array<{ pkg: string; symbol: string; path: string[] }> = [];
  let unknown = false;
  let loadedPackages = 0;

  for (const [pkg, symbols] of appCalls) {
    for (const symbol of symbols) {
      queue.push({ pkg, symbol, path: [`app -> ${pkg}.${symbol}`] });
    }
  }

  while (queue.length > 0 && loadedPackages < MAX_PACKAGES) {
    const item = queue.shift()!;

    if (item.pkg === targetPkg && targetSymbols.has(item.symbol)) {
      return { reachable: true, unknown: false, evidence: item.path };
    }

    const visitKey = `${item.pkg}#${item.symbol}`;
    if (visited.has(visitKey)) continue;
    visited.add(visitKey);

    let graph = graphCache.get(item.pkg);
    if (graph === undefined) {
      const dir = await resolveDir(item.pkg);
      graph = dir ? await buildPackageGraph(item.pkg, dir) : null;
      graphCache.set(item.pkg, graph);
      if (graph) loadedPackages++;
    }
    if (!graph) {
      unknown = true;
      continue;
    }

    const flag = { value: false };
    let targets = graph.exports.get(item.symbol) ?? [];

    if (targets.length === 0) {
      const defaultTargets = graph.exports.get('default') ?? [];
      const collected: CallTarget[] = [];
      for (const defaultTarget of defaultTargets) {
        if (defaultTarget.kind === 'local' && defaultTarget.file) {
          const nested = findFileExports(graph, defaultTarget.file)?.get(item.symbol);
          if (nested) collected.push(...nested);
        } else if (defaultTarget.kind === 'package' && defaultTarget.pkg) {
          collected.push({ kind: 'package', pkg: defaultTarget.pkg, symbol: item.symbol });
        }
      }
      targets = collected;
    }

    if (targets.length === 0) {
      unknown = true;
      continue;
    }

    const localQueue: string[] = [];
    for (const target of targets) {
      if (target.kind === 'package' && target.pkg && target.symbol) {
        queue.push({
          pkg: target.pkg,
          symbol: target.symbol,
          path: [...item.path, `${item.pkg}.${item.symbol} -> ${target.pkg}.${target.symbol}`].slice(-10),
        });
      } else {
        localQueue.push(...(await resolveLocalNodes(graph, target, 4, flag)));
      }
    }

    const seenNodes = new Set<string>();
    while (localQueue.length > 0) {
      const nodeId = localQueue.shift()!;
      if (seenNodes.has(nodeId)) continue;
      seenNodes.add(nodeId);

      const node = graph.functions.get(nodeId);
      if (!node) continue;

      if (graph.pkg === targetPkg && targetSymbols.has(node.name)) {
        return {
          reachable: true,
          unknown: false,
          evidence: [...item.path, `${graph.pkg}.${node.name}`].slice(-10),
        };
      }

      for (const call of node.calls) {
        if (call.kind === 'dynamic') {
          flag.value = true;
          continue;
        }
        if (call.kind === 'local') {
          localQueue.push(...(await resolveLocalNodes(graph, call, 4, flag)));
          continue;
        }
        if (call.pkg && call.symbol) {
          queue.push({
            pkg: call.pkg,
            symbol: call.symbol,
            path: [...item.path, `${item.pkg}.${item.symbol} -> ${call.pkg}.${call.symbol}`].slice(-10),
          });
        }
      }
    }

    for (const call of graph.moduleCalls) {
      if (call.kind === 'package' && call.pkg && call.symbol) {
        queue.push({
          pkg: call.pkg,
          symbol: call.symbol,
          path: [...item.path, `${item.pkg} (module) -> ${call.pkg}.${call.symbol}`].slice(-10),
        });
      }
    }

    if (flag.value) unknown = true;
  }

  if (loadedPackages >= MAX_PACKAGES) unknown = true;
  return { reachable: false, unknown, evidence: [] };
}
