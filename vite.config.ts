import { defineConfig } from 'vite';
import preact from '@preact/preset-vite';
import { createHash } from 'node:crypto';
import type { Plugin } from 'vite';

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
        const code = chunk.type === 'chunk' ? chunk.code : chunk.source;
        const hash = createHash('sha384').update(code).digest('base64');
        return `<${tag}${a}${attr}="/${file}" integrity="sha384-${hash}"${b}>`;
      });
      html.source = src;
    },
  };
}

export default defineConfig({
  root: 'web',
  plugins: [preact(), sri()],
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
