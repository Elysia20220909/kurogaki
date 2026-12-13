// Rich mock dataset barrel (preserves `@/lib/mock/data` compatibility).
export { activity } from "./data/activity";
export { assets, companies, findings } from "./data/assets";
export { explorationGraph, frontier, intents, stats } from "./data/exploration";
export {
  interceptDetails,
  interceptHistory,
  interceptPending,
  interceptRules,
} from "./data/intercept";
export {
  agentDetail,
  agents,
  judgmentAnswers,
  judgmentQuestions,
  judgmentResult,
  judgmentRuns,
  llmConfig,
  llmPool,
  llmProfiles,
  mcpServers,
  mcpToolsById,
  missingSkills,
  settings,
  skillCalls,
  skills,
  tools,
} from "./data/system";
export {
  ACTIVE_TASK,
  type ContainmentEvent,
  taskCategories,
  taskContainment,
  tasks,
  taskTemplates,
} from "./data/tasks";
export {
  audit,
  convTokens,
  dailyTokens,
  tokenSessions,
  tokenTotal,
  tokenWorkers,
  traffic,
  trafficDetail,
  trafficHosts,
} from "./data/telemetry";
export {
  assetRefsFor,
  commandRecords,
  conversationMessages,
  conversations,
  coverage,
  coverageGraph,
  llmRecordDetail,
  llmRecords,
  nodeAssetsFor,
  workspaceList,
  workspaceRead,
} from "./data/workspace";
