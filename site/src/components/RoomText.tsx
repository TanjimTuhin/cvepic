import type { Block, Inline } from "../lib/markdown";

/** Inline nodes of a hand-written room as elements and text (T21). Never raw HTML. */
function Inlines({ nodes }: { nodes: Inline[] }) {
  return (
    <>
      {nodes.map((n, i) => {
        switch (n.type) {
          case "text":
            return n.text;
          case "code":
            return <code key={i}>{n.text}</code>;
          case "strong":
            return (
              <strong key={i}>
                <Inlines nodes={n.children} />
              </strong>
            );
          case "em":
            return (
              <em key={i}>
                <Inlines nodes={n.children} />
              </em>
            );
          case "link":
            return (
              <a key={i} href={n.href} rel={n.external ? "noopener noreferrer" : undefined}>
                <Inlines nodes={n.children} />
              </a>
            );
        }
      })}
    </>
  );
}

/** The blocks of one part of a hand-written room. Headings are h4 (task titles are h3). */
export default function RoomText({ blocks }: { blocks: Block[] }) {
  return (
    <div class="room-text">
      {blocks.map((b, i) => {
        switch (b.type) {
          case "paragraph":
            return (
              <p key={i}>
                <Inlines nodes={b.children} />
              </p>
            );
          case "heading":
            return (
              <h4 key={i} class="room-text-heading">
                <Inlines nodes={b.children} />
              </h4>
            );
          case "quote":
            return (
              <blockquote key={i} class="room-description">
                <Inlines nodes={b.children} />
              </blockquote>
            );
          case "code":
            return (
              <pre key={i} class="room-text-code">
                <code>{b.text}</code>
              </pre>
            );
          case "list": {
            const items = b.items.map((item, j) => (
              <li key={j}>
                <Inlines nodes={item} />
              </li>
            ));
            return b.ordered ? (
              <ol key={i} class="room-text-ol">
                {items}
              </ol>
            ) : (
              <ul key={i} class="room-list">
                {items}
              </ul>
            );
          }
        }
      })}
    </div>
  );
}
