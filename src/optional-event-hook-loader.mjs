// Supply the verified entry bytes at their original URL. Relative imports
// and the real entry module's normal Node execution semantics are preserved.
let entry;

export function initialize(data) {
  entry = data;
}

export function resolve(specifier, context, nextResolve) {
  if (context.parentURL !== undefined) return nextResolve(specifier, context);
  if (specifier !== entry.url && specifier !== entry.file) throw Error('OPTIONAL_RELAY_ENTRY_CHANGED');
  return { url: entry.url, shortCircuit: true };
}

export function load(url, context, nextLoad) {
  if (url !== entry.url) return nextLoad(url, context);
  return { format: 'module', shortCircuit: true, source: entry.source };
}
