/** What we extract from a registry, whatever the ecosystem. */
export interface RegistryInfo {
  name: string;
  createdAt?: string;
  latestVersion?: string;
  versions: string[];
  weeklyDownloads?: number;
  repository?: string;
  /** Deprecation message on the latest version (npm). */
  deprecated?: string;
  /** Versions where every file was yanked (PyPI). */
  yankedVersions: string[];
}

/** `null` means the registry answered 404: the package does not exist. */
export type RegistryLookup = RegistryInfo | null;
