// Lets plain Node (24, or 22.18 and later) load the app's TypeScript: it strips
// the types by itself, and this resolves the "@/" imports.
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

const root = pathToFileURL(`${import.meta.dirname}/../`);

registerHooks({
  resolve(specifier, context, next) {
    if (!specifier.startsWith("@/")) return next(specifier, context);
    return { url: new URL(`${specifier.slice(2)}.ts`, root).href, format: "module-typescript", shortCircuit: true };
  },
});
