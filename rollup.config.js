import resolve from '@rollup/plugin-node-resolve';
import commonjs from '@rollup/plugin-commonjs';
import json from '@rollup/plugin-json';

export default {
  input: 'dist/phpcoin-crypto.browser.js',
  output: {
    file: 'dist/phpcoin-crypto.esm.js',
    format: 'es',
    sourcemap: true
  },
  plugins: [resolve(), commonjs(), json()]
};