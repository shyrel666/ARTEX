"use client";

import { useEffect, useRef } from "react";

import { setVisibleInterval } from "@/lib/polling";

/**
 * Visibility-aware polling hook: pauses scheduled fetches while the browser tab
 * is hidden, immediately runs one catch-up fetch when the tab returns visible,
 * and avoids overlapping in-flight async calls.
 */
export function useVisibleInterval(
  callback: () => unknown | Promise<unknown>,
  delayMs: number | null,
  enabled = true,
): void {
  const cbRef = useRef(callback);
  useEffect(() => {
    cbRef.current = callback;
  }, [callback]);

  useEffect(() => {
    if (!enabled || delayMs === null || delayMs < 0) return;
    return setVisibleInterval(() => cbRef.current(), delayMs);
  }, [delayMs, enabled]);
}
