import { useEffect } from "react";

import { useTaskStore } from "../store/taskStore";

export function useTaskBootstrap(taskId: string | undefined): void {
  const bootstrapTask = useTaskStore((state) => state.bootstrapTask);

  useEffect(() => {
    if (!taskId) return;
    void bootstrapTask(taskId);
  }, [taskId, bootstrapTask]);
}
