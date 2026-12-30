// Shared notation for values the guard cannot fully know.
// Marks inside an expanded word (private-use characters).
export const UNKNOWN = '\uE000'; // value not known, may be empty
export const SOME = '\uE001'; // value not known, but not empty
export const REMOTE = '\uE002'; // text that came from the network
export const SECRET = '\uE003'; // text read out of a secret file
const QUOTED_GLOB = { '*': '\uE010', '?': '\uE011', '[': '\uE012', '~': '\uE013', '{': '\uE014' };
const UNQUOTED = Object.fromEntries(Object.entries(QUOTED_GLOB).map(([a, b]) => [b, a]));

export const protect = (v) => v.replace(/[*?[~{]/g, (c) => QUOTED_GLOB[c]);
/** Literal text of an argument, with quoted glob characters put back. */
export const plain = (v) => v.replace(/[\uE010-\uE014]/g, (c) => UNQUOTED[c]);
/** For messages shown to people. */
export const show = (v) => plain(v).replace(/[\uE000-\uE003]/g, '…');
