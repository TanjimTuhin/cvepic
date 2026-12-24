import { t } from "../lib/i18n";
import { StatusMark, type TaskStatus } from "./TaskStatus";

export interface TaskItem {
  /** Author-defined slug; the section id is `task-{id}`. */
  id: string;
  title: string;
  status: TaskStatus;
}

interface Props {
  tasks: TaskItem[];
  onSelect?: (id: string) => void;
}

/** Room task list: links to each task section, with a status for each. */
export default function TaskList({ tasks, onSelect }: Props) {
  return (
    <nav aria-label={t("tasks.listLabel")} class="task-list">
      <ol>
        {tasks.map((task, i) => (
          <li key={task.id}>
            <a
              href={`#task-${task.id}`}
              aria-current={task.status === "current" ? "step" : undefined}
              onClick={onSelect ? () => onSelect(task.id) : undefined}
            >
              <StatusMark status={task.status} />
              <span class="task-list-number">{`${i + 1}`}</span> <span>{task.title}</span>
            </a>
          </li>
        ))}
      </ol>
    </nav>
  );
}
