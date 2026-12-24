/** Names used in scenarios (engine, view, state, field, matcher, result): lower-case kebab case. */
export const ID_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
export const MAX_ID_LENGTH = 40;

export const isId = (value: unknown): value is string =>
  typeof value === "string" && value.length <= MAX_ID_LENGTH && ID_PATTERN.test(value);
