// Content folders and room types of hand-written rooms (T21). No Node imports: the browser
// islands use this too (src/lib/content.ts is build-time only).

export type ContentFolder = "fundamentals" | "concepts" | "featured";
export type RoomType = "fundamentals" | "concept" | "featured";

/** Every content folder that holds rooms. */
export const CONTENT_FOLDERS: readonly ContentFolder[] = ["fundamentals", "concepts", "featured"];

const TYPES: Readonly<Record<ContentFolder, RoomType>> = { fundamentals: "fundamentals", concepts: "concept", featured: "featured" };

/** The room type of a content folder (as in content:check). */
export const roomTypeOf = (folder: ContentFolder): RoomType => TYPES[folder];
