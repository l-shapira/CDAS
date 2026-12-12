/**
 * Every download CDAS asks about is one item with an id, a size (when it is known before the download) and the requested items, so the user can
 * see exactly what will be fetched and opt out of any single item with `skip_downloads: ["<id>", ...]`.
 *
 * Ids: `dependency-list:<unit>` (packages CDAS obtains for one project), `windows-base-image` (the Windows SDK image) and
 * `nuget-packages` (the locked NuGet packages of the Windows part).
 */

export interface DownloadItem {
  id: string;
  /** Plain-language name of what is downloaded. */
  label: string;
  /** The files or images, one entry each. */
  files: string[];
  /** The kind of item shown to the user. */
  entry_kind?: "file" | "package" | "image";
  /** Size in bytes when it is known before downloading; null when it is not. */
  bytes: number | null;
  /** Shown as "unpacked" when the number is the size on disk rather than the download size. */
  unpacked?: boolean;
  host: string;
}

export function formatBytes(n: number): string {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GB`;
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} bytes`;
}

const MAX_FILES_SHOWN = 12;

export function describeDownloadItem(item: DownloadItem): string {
  const size = item.bytes === null ? "size not known before the download" : `${item.unpacked ? "about " : ""}${formatBytes(item.bytes)}${item.unpacked ? " unpacked" : ""}`;
  const shown = item.files.slice(0, MAX_FILES_SHOWN).join(", ");
  const more = item.files.length > MAX_FILES_SHOWN ? `, and ${item.files.length - MAX_FILES_SHOWN} more` : "";
  const kind = item.entry_kind ?? "file";
  const noun = kind === "package" ? (item.files.length === 1 ? "package" : "packages") : kind === "image" ? "image" : item.files.length === 1 ? "file" : "files";
  return `[${item.id}] ${item.label}: ${size}; from ${item.host}; ${noun}: ${shown}${more}`;
}

/** The numbered list shown with a download question. */
export function downloadListText(items: readonly DownloadItem[]): string {
  return items.map((i) => `- ${describeDownloadItem(i)}`).join("\n");
}

export const SKIP_HINT = "To skip one of these, ask again with skip_downloads set to its id (for example skip_downloads: [\"nuget-packages\"]); the part of the review that needs it is then left out with a plain note.";

export interface SkipSplit<T extends { id: string }> { keep: T[]; skipped: T[]; unknown: string[] }

/** Splits items by the user's skip list; ids that match nothing come back as `unknown` so a typo is reported, not silently ignored. */
export function splitSkipped<T extends { id: string }>(items: readonly T[], skip: readonly string[] | undefined, alsoKnown: readonly string[] = []): SkipSplit<T> {
  const wanted = new Set(skip ?? []);
  const keep = items.filter((i) => !wanted.has(i.id));
  const skipped = items.filter((i) => wanted.has(i.id));
  const known = new Set([...items.map((i) => i.id), ...alsoKnown]);
  return { keep, skipped, unknown: [...wanted].filter((id) => !known.has(id)).sort() };
}

export const unknownSkipNote = (unknown: readonly string[], valid: readonly string[]): string =>
  `skip_downloads named ${unknown.map((u) => `'${u}'`).join(", ")}, which matches no download in this review, so it was ignored. The ids in this review are: ${valid.length ? valid.join(", ") : "none"}.`;
