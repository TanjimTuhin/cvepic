// Dev-only: TaskPanel needs Preact children, which Astro cannot pass to an island.
import TaskPanel from "../components/TaskPanel";
import { SAMPLE_RECORD, SAMPLE_TASKS } from "./sample";

export default function TaskPanelDemo() {
  return (
    <TaskPanel
      defaultOpen={["affected"]}
      tasks={SAMPLE_TASKS.map((task) => ({
        ...task,
        content: (
          <p>
            <a href={`#task-${task.id}`}>{SAMPLE_RECORD.id}</a> {SAMPLE_RECORD.description}
          </p>
        ),
      }))}
    />
  );
}
