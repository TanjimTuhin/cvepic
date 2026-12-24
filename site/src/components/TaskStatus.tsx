import { t } from "../lib/i18n";

export type TaskStatus = "done" | "current" | "todo";

const ICONS: Record<TaskStatus, string> = {
  // check mark, filled dot, empty ring (shapes differ, not only colour)
  done: "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z",
  current: "M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z",
  todo: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zm0 2a6 6 0 1 1 0 12 6 6 0 0 1 0-12z",
};

/** Icon (decorative) + the status as screen-reader text. */
export function StatusMark({ status }: { status: TaskStatus }) {
  return (
    <span class={`task-status task-status-${status}`}>
      <svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
        <path d={ICONS[status]} />
      </svg>
      <span class="sr-only">{`${t(`tasks.status.${status}`)}: `}</span>
    </span>
  );
}
