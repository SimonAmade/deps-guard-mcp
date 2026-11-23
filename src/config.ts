/** All tunable thresholds live here so they can be discussed and changed in one place. */
export const CONFIG = {
  /** Package younger than this (days) → high-severity "new_package" signal. */
  newPackageHighDays: 30,
  /** Package younger than this (days) → medium-severity signal. */
  newPackageMediumDays: 90,
  /** npm weekly downloads under this → medium "low_downloads". */
  lowDownloadsMedium: 100,
  /** npm weekly downloads under this → low "low_downloads". */
  lowDownloadsLow: 1_000,
  /** Names shorter than this are not checked for typosquatting (too many legit neighbours: vue/vuex). */
  typosquatMinLength: 5,
  /** A similar-named package is "established" (typosquat downgraded to low) above these. */
  establishedWeeklyDownloads: 50_000,
  establishedAgeDays: 365,
  establishedVersionCount: 10,
  /** Max packages analysed per manifest, and parallel requests. */
  maxManifestPackages: 200,
  concurrency: 6,
} as const;
