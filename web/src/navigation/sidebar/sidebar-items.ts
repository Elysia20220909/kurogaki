import {
  Activity,
  BadgeCheck,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  Crosshair,
  FolderOpen,
  FolderSync,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  Plug,
  Radio,
  ScrollText,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Target,
  Terminal,
  Workflow,
  Wrench,
} from "lucide-react";

import { OFFENSIVE } from "@/config/app-config";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

const allItems: NavGroup[] = [
  {
    id: 1,
    label: "AegisLoop",
    items: [
      // 防御を中心に並べる（RFC 0001）。攻撃は防御を検証するためのシミュレーションとして最後に置く。
      { id: "dashboard", title: "Overview", url: "/dashboard", icon: LayoutDashboard },
      {
        id: "defensive",
        title: "Defensive",
        icon: ShieldAlert,
        subItems: [
          { id: "defensive-cases", title: "Cases", url: "/defensive", icon: ShieldAlert },
          { id: "security-sources", title: "Log connections", url: "/function/purple/sources", icon: Plug },
        ],
      },
      {
        id: "closed-loop",
        title: "Closed-loop",
        icon: Workflow,
        subItems: [
          { id: "loop-cycles", title: "Improvement cycles", url: "/closed-loop", icon: Workflow },
          { id: "purple", title: "Attack-defense verification", url: "/function/purple", icon: ShieldCheck },
        ],
      },
      { id: "game", title: "Containment Ops", url: "/game", icon: Crosshair, badge: "new" },
      {
        id: "offensive",
        title: "Attack simulation",
        icon: Target,
        subItems: [
          { id: "offensive-overview", title: "Offensive overview", url: "/offensive", icon: LayoutDashboard },
          { id: "tasks", title: "Tasks", url: "/function/tasks", icon: Target },
          { id: "assets", title: "Assets", url: "/function/assets", icon: Network },
          { id: "findings", title: "Findings", url: "/function/findings", icon: Bug },
          { id: "traffic", title: "Traffic", url: "/function/traffic", icon: Activity },
        ],
      },
    ],
  },
  {
    id: 3,
    label: "Tools",
    items: [
      { id: "chat", title: "Chat", url: "/chat", icon: MessageSquare },
      { id: "commands", title: "Tool executions", url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: "LLM records", url: "/function/llm-records", icon: Radio },
      { id: "sync", title: "Asset synchronization", url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: "Workspace", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 2,
    label: "System",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "Tools", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "Notifications", url: "/system/notify", icon: BellRing },
      { id: "intercept", title: "Intercept rules", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "Asset interception", url: "/system/intercept/assets", icon: Ban },
      { id: "target-ownership", title: "Target ownership", url: "/system/intercept/ownership", icon: BadgeCheck },
      { id: "approvals", title: "Approvals", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "ice", title: "Liminwall ICE", url: "/system/ice", icon: Shield },
      { id: "logs", title: "Logs", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "Settings", url: "/system/settings", icon: Settings2 },
    ],
  },
];

// 防御専用のビルド（RFC 0003）で出す項目。ここにない項目の API は、バックエンドが 404 を返す。
const DEFENSE_ONLY_IDS = new Set([
  "dashboard",
  "defensive",
  "defensive-cases",
  "security-sources",
  "closed-loop",
  "loop-cycles",
  "game",
  "llm-records",
  "llm",
  "notify",
  "ice",
  "logs",
  "settings",
]);

function defenseOnly(groups: NavGroup[]): NavGroup[] {
  return groups
    .map((group) => ({
      ...group,
      items: group.items
        .filter((item) => DEFENSE_ONLY_IDS.has(item.id))
        .map((item) =>
          item.subItems ? { ...item, subItems: item.subItems.filter((sub) => DEFENSE_ONLY_IDS.has(sub.id)) } : item,
        ),
    }))
    .filter((group) => group.items.length > 0);
}

export const sidebarItems: NavGroup[] = OFFENSIVE ? allItems : defenseOnly(allItems);
