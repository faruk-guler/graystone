import { defineConfig } from 'vite';

// The page may only run its own files. Styles are looser because xterm.js writes
// style elements. Left out of `wails dev`, where Vite needs inline scripts and a
// web socket.
const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
  + "object-src 'none'; base-uri 'none'; form-action 'none'";

const cspPlugin = {
  name: 'csp',
  apply: 'build',
  transformIndexHtml: () => [{
    tag: 'meta',
    attrs: { 'http-equiv': 'Content-Security-Policy', content: csp },
    injectTo: 'head-prepend',
  }],
};

export default defineConfig({
  plugins: [cspPlugin],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'esnext',
  },
});
