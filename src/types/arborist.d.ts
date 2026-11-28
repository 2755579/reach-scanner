declare module '@npmcli/arborist' {
  export interface ArboristNode {
    isRoot: boolean;
    name: string;
    version: string;
    dev: boolean;
    optional: boolean;
    depth: number;
    path: string;
    realpath?: string;
  }

  export interface ArboristTree {
    inventory: Map<string, ArboristNode>;
  }

  export default class Arborist {
    constructor(options: { path: string });
    loadVirtual(): Promise<ArboristTree>;
    loadActual(): Promise<ArboristTree>;
  }
}
