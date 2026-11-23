import { CONFIG } from "./config.js";
import { normalizePypiName } from "./registries/pypi.js";
import type { Ecosystem } from "./types.js";

/**
 * Reference lists of very popular packages: the usual typosquatting targets.
 * Deliberately short and hand-curated; a larger list would raise false positives.
 */
export const POPULAR: Record<Ecosystem, readonly string[]> = {
  npm: [
    "express", "react", "react-dom", "lodash", "axios", "chalk", "commander", "debug", "moment",
    "request", "webpack", "typescript", "eslint", "prettier", "jest", "dotenv", "uuid", "cors",
    "mongoose", "dayjs", "jsonwebtoken", "bcrypt", "bcryptjs", "nodemon", "socket.io", "redux",
    "yargs", "inquirer", "body-parser", "cookie-parser", "multer", "passport", "sequelize",
    "mysql2", "pg", "redis", "ioredis", "sharp", "puppeteer", "playwright", "vitest", "rollup",
    "esbuild", "tailwindcss", "postcss", "autoprefixer", "classnames", "styled-components",
    "graphql", "apollo-server", "next", "nuxt", "svelte", "angular", "rxjs", "underscore",
    "async", "glob", "minimist", "semver", "colors", "node-fetch", "cross-env", "rimraf",
  ],
  PyPI: [
    "requests", "numpy", "pandas", "django", "flask", "urllib3", "boto3", "botocore", "setuptools",
    "pyyaml", "matplotlib", "scipy", "pillow", "fastapi", "pydantic", "sqlalchemy",
    "beautifulsoup4", "cryptography", "pytest", "certifi", "jinja2", "click", "httpx", "selenium",
    "scrapy", "tensorflow", "torch", "scikit-learn", "opencv-python", "psycopg2", "psycopg2-binary",
    "celery", "redis", "uvicorn", "gunicorn", "aiohttp", "python-dateutil", "six", "packaging",
    "openai", "anthropic", "langchain", "transformers", "huggingface-hub", "colorama", "tqdm",
    "paramiko", "pyjwt", "bcrypt", "lxml", "openpyxl", "pymongo", "docker", "kubernetes",
  ],
};

const normalize = (eco: Ecosystem, name: string) =>
  eco === "PyPI" ? normalizePypiName(name) : name.toLowerCase();

/**
 * Edit distance where swapping two adjacent letters costs 1 (optimal string alignment /
 * restricted Damerau-Levenshtein). Plain Levenshtein counts "axois" vs "axios" as 2, which
 * let the most common typo slip under the threshold for short names.
 */
export function editDistance(a: string, b: string): number {
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        v = Math.min(v, d[i - 2]![j - 2]! + 1);
      }
      d[i]![j] = v;
    }
  }
  return d[a.length]![b.length]!;
}

export interface TyposquatMatch {
  target: string;
  distance: number;
}

/**
 * Returns the closest popular package if `name` is suspiciously close to it.
 * Separator/scope tricks are covered too: "python_dateutil" vs "python-dateutil" (PyPI
 * normalization makes them identical, which is correct), "expresss", "@evil/lodash".
 */
export function findTyposquat(ecosystem: Ecosystem, name: string): TyposquatMatch | null {
  const bare = normalize(ecosystem, name.replace(/^@[^/]+\//, ""));
  const full = normalize(ecosystem, name);
  const list = POPULAR[ecosystem];

  if (list.some((p) => normalize(ecosystem, p) === full)) return null; // it IS the popular one
  // "@someone/lodash" re-publishing a famous unscoped name under a scope.
  // (@types/* are the legitimate type definitions for those packages.)
  if (name.startsWith("@") && !name.startsWith("@types/") && list.some((p) => normalize(ecosystem, p) === bare)) {
    return { target: bare, distance: 0 };
  }
  // Scoped names: only the exact-copy case above. Comparing the bare part produced false
  // positives on legitimate packages, e.g. "@modelcontextprotocol/server" vs "semver".
  if (name.startsWith("@")) return null;
  if (bare.length < CONFIG.typosquatMinLength) return null;

  const limit = bare.length >= 8 ? 2 : 1;
  let best: TyposquatMatch | null = null;
  for (const p of list) {
    const d = editDistance(bare, normalize(ecosystem, p));
    if (d > 0 && d <= limit && (!best || d < best.distance)) best = { target: p, distance: d };
  }
  return best;
}
