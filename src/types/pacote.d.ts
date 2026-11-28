declare module 'pacote' {
  export interface PacoteManifest {
    version: string;
    dist?: {
      tarball?: string;
      unpackedSize?: number;
    };
  }

  const pacote: {
    manifest(spec: string, options?: Record<string, unknown>): Promise<PacoteManifest>;
    extract(spec: string, destination: string, options?: Record<string, unknown>): Promise<void>;
  };

  export default pacote;
}
