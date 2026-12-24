import type { ComponentChildren } from "preact";
import { useId, useState } from "preact/hooks";

interface Props {
  term: string;
  /** Plain text (from content/glossary), rendered as text. */
  definition: string;
  /** What to show in the sentence; defaults to the term. */
  children?: ComponentChildren;
}

/**
 * A term with a tooltip (WAI-ARIA APG tooltip): shown on hover and on keyboard focus,
 * stays while the pointer is over it (WCAG 1.4.13), Escape hides it.
 */
export default function GlossaryTerm({ term, definition, children }: Props) {
  const [open, setOpen] = useState(false);
  const [focused, setFocused] = useState(false);
  const id = useId();
  return (
    <span
      class="glossary"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(focused)}
    >
      <button
        type="button"
        class="glossary-term"
        aria-describedby={id}
        onFocus={() => {
          setFocused(true);
          setOpen(true);
        }}
        onBlur={() => {
          setFocused(false);
          setOpen(false);
        }}
        onClick={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key === "Escape") setOpen(false);
        }}
      >
        {children ?? term}
      </button>
      <span id={id} role="tooltip" class="glossary-tip" hidden={!open}>
        {definition}
      </span>
    </span>
  );
}
