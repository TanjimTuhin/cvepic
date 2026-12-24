import type { ComponentChildren } from "preact";
import { useEffect, useId, useRef, useState } from "preact/hooks";

interface Props {
  term: string;
  /** Plain text (from content/glossary), rendered as text. */
  definition: string;
  /** What to show in the sentence; defaults to the term. */
  children?: ComponentChildren;
}

/**
 * A term with a tooltip (WAI-ARIA APG tooltip): shown on hover and on keyboard focus,
 * stays while the pointer is over it (WCAG 1.4.13), Escape hides it wherever focus is.
 */
export default function GlossaryTerm({ term, definition, children }: Props) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const focused = useRef(false);
  // Set by Escape: the tooltip stays hidden until the next hover, focus or click.
  const dismissed = useRef(false);
  const show = () => {
    dismissed.current = false;
    setOpen(true);
  };

  // Escape must dismiss the tooltip even when it was opened by hover alone (WCAG 1.4.13).
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      dismissed.current = true;
      setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <span class="glossary" onMouseEnter={show} onMouseLeave={() => setOpen(focused.current && !dismissed.current)}>
      <button
        type="button"
        class="glossary-term"
        aria-describedby={id}
        onFocus={() => {
          focused.current = true;
          show();
        }}
        onBlur={() => {
          focused.current = false;
          setOpen(false);
        }}
        onClick={show}
      >
        {children ?? term}
      </button>
      <span id={id} role="tooltip" class="glossary-tip" hidden={!open}>
        {definition}
      </span>
    </span>
  );
}
