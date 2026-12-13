// Real backend client barrel (preserves `@/lib/api` compatibility).
import { defenseApi } from "./api/defense";
import { explorationApi } from "./api/exploration";
import { systemApi } from "./api/system";
import { tasksApi } from "./api/tasks";

export { HttpError, http, openSse } from "./api/client";

export const api = {
  ...tasksApi,
  ...explorationApi,
  ...systemApi,
  ...defenseApi,
};
