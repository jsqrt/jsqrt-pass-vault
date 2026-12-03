import { defineConfig } from 'vite';
import preact from '@preact/preset-vite';
import { createHash } from 'node:crypto';
import { execSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import type { Plugin } from 'vite';

// Build identity. The commit goes into the bundle, so the same commit always produces the same files; the build
// time stays out of it for the same reason. Cloudflare Workers Builds passes the commit in WORKERS_CI_COMMIT_SHA;
// elsewhere it is read from git, and a working tree with uncommitted changes is "dev".
// The repository URL comes from package.json, never from the git remote, which can carry an access token.
const sh = (cmd: string) => { try { return execSync(cmd, { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch { return ''; } };
const fromGit = () => (sh('git status --porcelain') === '' ? sh('git rev-parse HEAD') : '');
const commit = process.env.BUILD_COMMIT || process.env.WORKERS_CI_COMMIT_SHA || fromGit() || 'dev';
const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
const repo = String(process.env.BUILD_REPO || pkg.repository?.url || '').replace(/^git\+/, '').replace(/\.git$/, '').replace(/\/+$/, '');

const sha384 = (data: string | Uint8Array) => 'sha384-' + createHash('sha384').update(data).digest('base64');

/** Adds Subresource Integrity hashes to every script and stylesheet in index.html. */
function sri(): Plugin {
  return {
    name: 'sri',
    enforce: 'post',
    apply: 'build',
    generateBundle(_, bundle) {
      const html = bundle['index.html'] as any;
      if (!html) return;
      let src: string = html.source;
      src = src.replace(/<(script|link)([^>]*?)(src|href)="\/([^"]+\.(?:js|css))"([^>]*)>/g, (m, tag, a, attr, file, b) => {
        const chunk: any = bundle[file];
        if (!chunk || /integrity=/.test(m)) return m;
        return `<${tag}${a}${attr}="/${file}" integrity="${sha384(chunk.type === 'chunk' ? chunk.code : chunk.source)}"${b}>`;
      });
      html.source = src;
    },
  };
}

/**
 * Writes /version.json: the commit and the SHA-384 of every built file, so a deployment can be compared
 * with a build of the same commit (see docs/VERIFY.md). Runs after `sri`, so index.html is hashed as served.
 */
function versionManifest(): Plugin {
  return {
    name: 'version-manifest',
    enforce: 'post',
    apply: 'build',
    generateBundle(_, bundle) {
      const files: Record<string, string> = {};
      for (const name of Object.keys(bundle).sort()) {
        const item: any = bundle[name];
        files[name] = sha384(item.type === 'chunk' ? item.code : item.source);
      }
      this.emitFile({ type: 'asset', fileName: 'version.json', source: JSON.stringify({ commit, repo, files }, null, 2) + '\n' });
    },
  };
}

export default defineConfig({
  root: 'web',
  plugins: [preact(), sri(), versionManifest()],
  define: { __BUILD__: JSON.stringify({ commit, repo }) },
  build: {
    outDir: '../dist',
    emptyOutDir: true,
    sourcemap: false,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    target: 'es2022',
  },
  server: { proxy: { '/api': 'http://127.0.0.1:8787' } },
});
