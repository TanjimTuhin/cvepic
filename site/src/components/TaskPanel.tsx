import type { ComponentChildren } from "preact";
import { useRef, useState } from "preact/hooks";
import { t } from "../lib/i18n";
import { StatusMark, type TaskStatus } from "./TaskStatus";

export interface TaskSection {
  /** Author-defined slug; ids are `task-{id}`, `task-{id}-header`, `task-{id}-panel`. */
  id: string;
  title: string;
  status: TaskStatus;
  content: ComponentChildren;
}

interface Props {
  tasks: TaskSection[];
  /** Ids of the tasks open at first render (uncontrolled). */
  defaultOpen?: string[];
  /** Controlled mode: the ids of the open tasks; header clicks call `onToggle` instead. */
  open?: string[];
  onToggle?: (id: string) => void;
}

/**
 * Accordion of room tasks (WAI-ARIA APG accordion): heading buttons with aria-expanded,
 * Enter/Space toggle, ArrowUp/ArrowDown/Home/End move between headers. Several may be open.
 */
export default function TaskPanel({ tasks, defaultOpen = [], open: controlled, onToggle }: Props) {
  const [own, setOwn] = useState<Set<string>>(() => new Set(defaultOpen));
  const open = controlled ? new Set(controlled) : own;
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);

  const toggle = (id: string) => {
    if (controlled) {
      onToggle?.(id);
      return;
    }
    setOwn((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const onKeyDown = (e: KeyboardEvent, i: number) => {
    const n = tasks.length;
    const target = { ArrowDown: (i + 1) % n, ArrowUp: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (target === undefined) return;
    e.preventDefault();
    buttons.current[target]?.focus();
  };

  return (
    <div class="task-panel">
      {tasks.map((task, i) => {
        const isOpen = open.has(task.id);
        const headerId = `task-${task.id}-header`;
        const panelId = `task-${task.id}-panel`;
        return (
          <section key={task.id} id={`task-${task.id}`} class="task-panel-item">
            <h3>
              <button
                type="button"
                id={headerId}
                class="task-panel-header"
                aria-expanded={isOpen ? "true" : "false"}
                aria-controls={panelId}
                ref={(el) => {
                  buttons.current[i] = el;
                }}
                onClick={() => toggle(task.id)}
                onKeyDown={(e) => onKeyDown(e, i)}
              >
                <StatusMark status={task.status} />
                <span class="task-panel-number">{t("tasks.number", { n: i + 1 })}</span>{" "}
                <span>{task.title}</span>
              </button>
            </h3>
            <div id={panelId} role="region" aria-labelledby={headerId} class="task-panel-body" hidden={!isOpen}>
              {task.content}
            </div>
          </section>
        );
      })}
    </div>
  );
}
