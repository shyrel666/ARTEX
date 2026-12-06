"use client";

import * as React from "react";

import { AlertTriangleIcon, ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { ApprovalRecords } from "@/components/approval-records";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { ScopeGateStatus, Task } from "@/lib/types";

export function InterceptTab({
  taskId,
  task,
  onTaskUpdated,
}: {
  taskId: string;
  task?: Task | null;
  onTaskUpdated?: () => void;
}) {
  const [strictScope, setStrictScope] = React.useState(Boolean(task?.strict_scope));
  const [gateStatus, setGateStatus] = React.useState<ScopeGateStatus | null>(task?.scope_gate_status ?? null);
  const [toggling, setToggling] = React.useState(false);

  React.useEffect(() => {
    setStrictScope(Boolean(task?.strict_scope));
    setGateStatus(task?.scope_gate_status ?? null);
  }, [task?.strict_scope, task?.scope_gate_status]);

  async function toggleStrict(next: boolean) {
    setToggling(true);
    try {
      const updated = await api.setTaskStrictScope(taskId, next);
      setStrictScope(Boolean(updated.strict_scope));
      setGateStatus(updated.scope_gate_status ?? null);
      toast.success(next ? "已开启严格范围门禁" : "已关闭严格范围门禁");
      onTaskUpdated?.();
    } catch (e) {
      toast.error(`切换失败：${(e as Error).message}`);
    } finally {
      setToggling(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <ShieldCheckIcon className="size-4 text-sky-500" />
          <span className="font-medium">严格范围门禁</span>
          {strictScope ? (
            <Badge variant={gateStatus && gateStatus.allow_count === 0 ? "destructive" : "default"}>
              已开启 · 放行 {gateStatus?.allow_count ?? 0} / 拦截 {gateStatus?.block_count ?? 0}
            </Badge>
          ) : (
            <Badge variant="outline">已关闭</Badge>
          )}
          <span className="text-muted-foreground text-xs">
            非人工白名单目标将在任务专属门禁代理层被拒绝出站，详细白名单规则可在「总览」页管理。
          </span>
        </div>
        <Switch
          checked={strictScope}
          disabled={toggling}
          aria-label="切换严格范围门禁"
          onCheckedChange={(v) => void toggleStrict(v)}
        />
      </div>
      {strictScope && gateStatus && gateStatus.allow_count === 0 && (
        <Alert variant="destructive">
          <AlertTriangleIcon className="size-4" />
          <AlertTitle>当前白名单为空，所有出站将被拒绝</AlertTitle>
          <AlertDescription>
            请在「总览」页添加人工测试范围、关联企业人工范围或「允许」规则；Agent 自动发现的范围与模糊允许规则不会放行。
          </AlertDescription>
        </Alert>
      )}
      <ApprovalRecords key={taskId} taskId={taskId} />
    </div>
  );
}
