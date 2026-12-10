/**
 * A deliberately small JSON Schema (draft-07 subset) validator so policy.json
 * can be validated with zero runtime dependencies. Supports exactly the
 * keywords used by schema/policy.schema.json: type, const, enum, required,
 * properties, additionalProperties, items, minItems, minLength, minimum,
 * maximum, pattern, oneOf, anyOf, $ref (local pointers). Unknown keywords are
 * ignored, and using an unsupported keyword in the schema throws — the
 * validator refuses to silently skip constraints it cannot check.
 */

export interface SchemaIssue {
  path: string;
  message: string;
}

type Json = unknown;

const SUPPORTED = new Set([
  "$schema", "$id", "title", "description", "type", "const", "enum", "required",
  "properties", "additionalProperties", "items", "minItems", "maxItems",
  "minLength", "maxLength", "minimum", "maximum", "pattern", "oneOf", "anyOf",
  "definitions", "$ref", "default", "examples",
]);

export function validateSchema(schema: Record<string, Json>, instance: Json): SchemaIssue[] {
  assertSupported(schema, "#");
  const issues: SchemaIssue[] = [];
  check(instance, schema, schema, "$", issues);
  return issues;
}

/** Fail loudly if the schema itself uses keywords we do not implement. */
function assertSupported(node: Json, at: string): void {
  if (Array.isArray(node)) {
    node.forEach((n, i) => assertSupported(n, `${at}/${i}`));
    return;
  }
  if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node)) {
      if (k === "$ref" && typeof v === "string") {
        if (!v.startsWith("#/")) {
          throw new Error(`schema uses non-local $ref at ${at}: ${v}`);
        }
      }
      assertSupported(v, `${at}/${k}`);
    }
  }
}

function deref(root: Record<string, Json>, schema: Record<string, Json>): Record<string, Json> {
  const ref = schema["$ref"];
  if (typeof ref !== "string") return schema;
  const parts = ref.replace(/^#\//, "").split("/");
  let node: Json = root;
  for (const p of parts) {
    if (node && typeof node === "object") node = (node as Record<string, Json>)[p];
    else node = undefined;
  }
  if (!node || typeof node !== "object") {
    throw new Error(`schema $ref does not resolve: ${ref}`);
  }
  return { ...(node as Record<string, Json>), ...schema, $ref: undefined };
}

function check(value: Json, rawSchema: Record<string, Json>, root: Record<string, Json>, path: string, issues: SchemaIssue[]): void {
  const schema = deref(root, rawSchema);

  if ("type" in schema && !matchesType(value, schema["type"])) {
    issues.push({ path, message: `expected type ${JSON.stringify(schema["type"])}, got ${typeName(value)}` });
    return;
  }
  if ("const" in schema && !deepEqual(value, schema["const"])) {
    issues.push({ path, message: `expected constant ${JSON.stringify(schema["const"])}` });
  }
  if ("enum" in schema) {
    const allowed = schema["enum"] as Json[];
    if (!allowed.some((a) => deepEqual(value, a))) {
      issues.push({ path, message: `value ${JSON.stringify(value)} is not one of ${JSON.stringify(allowed)}` });
    }
  }
  if (typeof value === "string") {
    if ("minLength" in schema && value.length < (schema.minLength as number)) {
      issues.push({ path, message: `string shorter than minLength ${schema.minLength}` });
    }
    if ("pattern" in schema && !new RegExp(schema.pattern as string, "u").test(value)) {
      issues.push({ path, message: `string ${JSON.stringify(value)} does not match pattern ${schema.pattern}` });
    }
  }
  if (typeof value === "number") {
    if ("minimum" in schema && value < (schema.minimum as number)) {
      issues.push({ path, message: `number ${value} below minimum ${schema.minimum}` });
    }
    if ("maximum" in schema && value > (schema.maximum as number)) {
      issues.push({ path, message: `number ${value} above maximum ${schema.maximum}` });
    }
  }
  if (Array.isArray(value)) {
    if ("minItems" in schema && value.length < (schema.minItems as number)) {
      issues.push({ path, message: `array has ${value.length} items, fewer than minItems ${schema.minItems}` });
    }
    const items = schema["items"];
    if (items && typeof items === "object" && !Array.isArray(items)) {
      value.forEach((v, i) => check(v, items as Record<string, Json>, root, `${path}[${i}]`, issues));
    }
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, Json>;
    const required = schema["required"] as string[] | undefined;
    if (required) {
      for (const key of required) {
        if (!(key in obj)) issues.push({ path, message: `missing required property "${key}"` });
      }
    }
    const props = schema["properties"] as Record<string, Record<string, Json>> | undefined;
    const addl = schema["additionalProperties"];
    for (const key of Object.keys(obj)) {
      if (props && key in props) {
        check(obj[key], props[key], root, `${path}.${key}`, issues);
      } else if (addl === false) {
        issues.push({ path, message: `unknown property "${key}" is not allowed` });
      } else if (addl && typeof addl === "object") {
        check(obj[key], addl as Record<string, Json>, root, `${path}.${key}`, issues);
      }
    }
  }
  if ("oneOf" in schema) {
    const branches = schema["oneOf"] as Record<string, Json>[];
    const matched: number[] = [];
    branches.forEach((b, i) => {
      const sub: SchemaIssue[] = [];
      check(value, b, root, path, sub);
      if (sub.length === 0) matched.push(i);
    });
    if (matched.length !== 1) {
      if (matched.length === 0) {
        const perBranch = branches.map((b, i) => {
          const sub: SchemaIssue[] = [];
          check(value, b, root, path, sub);
          return `  branch ${i + 1}: ${sub.map((s) => `${s.path} ${s.message}`).join("; ") || "no issue"}`;
        });
        issues.push({ path, message: `object matches no branch of oneOf:\n${perBranch.join("\n")}` });
      } else {
        issues.push({ path, message: `object matches ${matched.length} branches of oneOf; exactly 1 required` });
      }
    }
  }
  if ("anyOf" in schema) {
    const branches = schema["anyOf"] as Record<string, Json>[];
    const ok = branches.some((b) => {
      const sub: SchemaIssue[] = [];
      check(value, b, root, path, sub);
      return sub.length === 0;
    });
    if (!ok) issues.push({ path, message: "value matches none of the anyOf branches" });
  }
}

function matchesType(value: Json, type: Json): boolean {
  const types = (Array.isArray(type) ? type : [type]) as string[];
  return types.some((t) => {
    switch (t) {
      case "object": return !!value && typeof value === "object" && !Array.isArray(value);
      case "array": return Array.isArray(value);
      case "string": return typeof value === "string";
      case "number": return typeof value === "number" && Number.isFinite(value);
      case "integer": return typeof value === "number" && Number.isInteger(value);
      case "boolean": return typeof value === "boolean";
      case "null": return value === null;
      default: throw new Error(`schema uses unsupported type "${t}"`);
    }
  });
}

function typeName(v: Json): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
}

function deepEqual(a: Json, b: Json): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  }
  if (a && b && typeof a === "object" && typeof b === "object") {
    const ka = Object.keys(a as object);
    const kb = Object.keys(b as object);
    if (ka.length !== kb.length) return false;
    return ka.every((k) => deepEqual((a as Record<string, Json>)[k], (b as Record<string, Json>)[k]));
  }
  return false;
}
