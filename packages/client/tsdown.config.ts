import { defineConfig, type UserConfig } from 'tsdown';

const common: UserConfig = {
  entry: ['src/index.ts'],
  deps: {
    neverBundle: ['@phonicfactory/bouncer-shared', /^@phonicfactory\/bouncer-shared\//, 'zod'],
  },
  dts: true,
  sourcemap: false,
  treeshake: true,
  target: 'es2022',
  fixedExtension: false,
  clean: false,
  outputOptions: { strict: true },
};

export default defineConfig([
  { ...common, format: 'esm', outDir: 'dist/esm' },
  { ...common, format: 'cjs', outDir: 'dist/cjs' },
]);
