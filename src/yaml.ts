/**
 * Minimal YAML-subset parser used ONLY to structurally validate the workflow
 * templates this package ships. It supports the subset GitHub Actions files
 * in this repo use: nested block mappings, block sequences, scalars (quoted /
 * bare / ${{ expressions }}), block scalars (| and >), comments, flow
 * sequences on one line. It is NOT a general YAML implementation and says so;
 * `workflow lint` prefers actionlint when installed and falls back to this.
 *
 * Key behaviour for the classic trap: in YAML 1.1 a bare `on:` key parses to
 * boolean true in many parsers. GitHub accepts either, but templates here
 * quote it as "on":. The parser records keys verbatim so lint rules can
 * assert the quoting.
 */

export type YamlValue = string | YamlMap | YamlSeq | null;
export interface YamlMap {
  kind: "map";
  /** Insertion order preserved. Raw key text including any quotes. */
  entries: { rawKey: string; key: string; value: YamlValue; quotedKey: boolean }[];
}
export interface YamlSeq {
  kind: "seq";
  items: YamlValue[];
}

export class YamlParseError extends Error {
  constructor(message: string, readonly line: number) {
    super(`${message} (line ${line})`);
    this.name = "YamlParseError";
  }
}

interface Line {
  indent: number;
  text: string; // content after indent, comments stripped outside quotes
  no: number;
}

export function parseYamlSubset(src: string): YamlValue {
  const rawLines = src.split(/\r?\n/);
  const lines: Line[] = [];
  rawLines.forEach((l, i) => {
    const stripped = stripComment(l);
    if (!stripped.trim()) return;
    if (/^\s*(-\s*)?\{\{|^%|^\s*<<:/.test(stripped)) {
      throw new YamlParseError("construct outside supported YAML subset", i + 1);
    }
    const indent = stripped.match(/^\s*/)![0].length;
    if (stripped.slice(0, indent).includes("\t")) {
      throw new YamlParseError("tab used for indentation", i + 1);
    }
    lines.push({ indent, text: stripped.slice(indent).trimEnd(), no: i + 1 });
  });
  if (lines.length === 0) return null;
  const [value, next] = parseBlock(lines, 0, lines[0].indent);
  if (next < lines.length) {
    throw new YamlParseError(`unexpected content at indentation ${lines[next].indent}`, lines[next].no);
  }
  return value;
}

function stripComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "'" && !inDouble) inSingle = !inSingle;
    else if (c === '"' && !inSingle) inDouble = !inDouble;
    else if (c === "#" && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseBlock(lines: Line[], start: number, indent: number): [YamlValue, number] {
  if (start >= lines.length) return [null, start];
  if (lines[start].text.startsWith("- ") || lines[start].text === "-") {
    return parseSeq(lines, start, indent);
  }
  return parseMap(lines, start, indent);
}

function parseMap(lines: Line[], start: number, indent: number): [YamlMap, number] {
  const map: YamlMap = { kind: "map", entries: [] };
  let i = start;
  while (i < lines.length && lines[i].indent === indent) {
    const line = lines[i];
    const m = line.text.match(/^("(?:[^"\\]|\\.)*"|'[^']*'|[^\s:][^:]*?)\s*:(?:\s+(.*))?$/);
    if (!m) throw new YamlParseError(`not a mapping entry: "${line.text}"`, line.no);
    const rawKey = m[1];
    const inline = m[2];
    const { value: key, quoted } = unquote(rawKey);
    i++;
    let value: YamlValue;
    if (inline !== undefined && inline !== "") {
      value = parseScalar(inline);
      if (inline === "|" || inline === ">" || inline === "|-" || inline === ">-") {
        // consume block scalar as opaque text
        const parts: string[] = [];
        while (i < lines.length && lines[i].indent > indent) {
          parts.push(lines[i].text);
          i++;
        }
        value = parts.join("\n");
      }
    } else if (i < lines.length && lines[i].indent > indent) {
      [value, i] = parseBlock(lines, i, lines[i].indent);
    } else if (i < lines.length && lines[i].indent === indent && lines[i].text.startsWith("- ")) {
      [value, i] = parseSeq(lines, i, indent);
    } else {
      value = null;
    }
    map.entries.push({ rawKey, key, value, quotedKey: quoted });
  }
  return [map, i];
}

function parseSeq(lines: Line[], start: number, indent: number): [YamlSeq, number] {
  const seq: YamlSeq = { kind: "seq", items: [] };
  let i = start;
  while (i < lines.length && lines[i].indent === indent && (lines[i].text === "-" || lines[i].text.startsWith("- "))) {
    const line = lines[i];
    const rest = line.text === "-" ? "" : line.text.slice(2).trim();
    i++;
    if (rest && !rest.includes(":")) {
      seq.items.push(parseScalar(rest));
    } else if (rest) {
      // inline mapping item: rewrite as a map block at deeper indent
      const sub: Line[] = [{ indent: indent + 2, text: rest, no: line.no }];
      while (i < lines.length && lines[i].indent > indent) {
        sub.push(lines[i]);
        i++;
      }
      const [value] = parseBlock(sub, 0, indent + 2);
      seq.items.push(value);
    } else if (i < lines.length && lines[i].indent > indent) {
      const [value, ni] = parseBlock(lines, i, lines[i].indent);
      seq.items.push(value);
      i = ni;
    } else {
      seq.items.push(null);
    }
  }
  return [seq, i];
}

function parseScalar(s: string): YamlValue {
  if (s.startsWith("[")) return s; // flow seq kept opaque; lint only checks structure
  const { value, quoted } = unquote(s);
  if (quoted) return value;
  if (/^(true|false|yes|no|on|off|null|~)$/i.test(value)) {
    // Keep bare boolean-ish words verbatim: lint rules want to SEE that `on`
    // was written unquoted, GitHub Actions semantics aside.
    return value;
  }
  return value;
}

function unquote(s: string): { value: string; quoted: boolean } {
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    return { value: s.slice(1, -1).replace(/\\(["\\])/g, "$1"), quoted: true };
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return { value: s.slice(1, -1).replace(/''/g, "'"), quoted: true };
  }
  return { value: s, quoted: false };
}

/** Type guards for the YamlValue discriminated union. */
export function isYamlMap(v: YamlValue | undefined): v is YamlMap {
  return v !== undefined && v !== null && typeof v === "object" && v.kind === "map";
}
export function isYamlSeq(v: YamlValue | undefined): v is YamlSeq {
  return v !== undefined && v !== null && typeof v === "object" && v.kind === "seq";
}

export function mapGet(map: YamlValue, key: string): YamlValue | undefined {
  if (!isYamlMap(map)) return undefined;
  return map.entries.find((e) => e.key === key)?.value;
}
export function mapHas(map: YamlValue, key: string): boolean {
  if (!isYamlMap(map)) return false;
  return map.entries.some((e) => e.key === key);
}
