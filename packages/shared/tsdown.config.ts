import { defineConfig, type UserConfig } from 'tsdown';

const entry = ['src/index.ts', 'src/nsid.ts'];

const common: UserConfig = {
  entry,
  // Keep zod external so consumers share a single zod module instance.
  deps: { neverBundle: ['zod'] },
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
