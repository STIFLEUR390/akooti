import { useCallback, useEffect, useRef, useState } from "react";

import type { TotpDetails } from "../lib/ipc";

interface TotpPort {
  totpDetails(id: string): Promise<TotpDetails>;
}

/** Seconds left in the active TOTP window (defaults to 30s). */
export function totpSecondsLeft(nowMs = Date.now(), period = 30): number {
  const safePeriod = Math.max(1, period);
  const seconds = Math.floor(nowMs / 1_000) % safePeriod;
  return safePeriod - seconds;
}

function totpWindowIndex(nowMs: number, period: number): number {
  const safePeriod = Math.max(1, period);
  return Math.floor(nowMs / (safePeriod * 1_000));
}

/**
 * Keeps a live TOTP code for one item, supporting SHA-1/SHA-256/SHA-512, 6/8 digits,
 * and arbitrary RFC 6238 periods.
 *
 * Tracks the time-step window index directly so timer jitter never skips a rollover.
 */
export function useTotp(api: TotpPort, itemId: string | null, enabled: boolean) {
  const [code, setCode] = useState<string | null>(null);
  const [period, setPeriod] = useState(30);
  const [digits, setDigits] = useState(6);
  const [algorithm, setAlgorithm] = useState<"SHA1" | "SHA256" | "SHA512">("SHA1");
  const [seconds, setSeconds] = useState(() => totpSecondsLeft(Date.now(), 30));
  const lastWindowRef = useRef<number>(totpWindowIndex(Date.now(), 30));

  const refresh = useCallback(async () => {
    if (!itemId || !enabled) {
      setCode(null);
      return;
    }
    try {
      const details = await api.totpDetails(itemId);
      setCode(details.value);
      setPeriod(details.period);
      setDigits(details.digits);
      setAlgorithm(details.algorithm);
      const nowMs = Date.now();
      lastWindowRef.current = totpWindowIndex(nowMs, details.period);
      setSeconds(totpSecondsLeft(nowMs, details.period));
    } catch {
      // No TOTP seed, an invalid seed, or a locked vault: no code to show.
      setCode(null);
    }
  }, [api, enabled, itemId]);

  useEffect(() => {
    setCode(null);
    setPeriod(30);
    setDigits(6);
    setAlgorithm("SHA1");
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    const tick = () => {
      const nowMs = Date.now();
      const currentWindow = totpWindowIndex(nowMs, period);
      setSeconds(totpSecondsLeft(nowMs, period));
      if (currentWindow !== lastWindowRef.current) {
        lastWindowRef.current = currentWindow;
        void refresh();
      }
    };
    const interval = setInterval(tick, 500);
    return () => clearInterval(interval);
  }, [enabled, period, refresh]);

  return { code, seconds, period, digits, algorithm, refresh };
}
