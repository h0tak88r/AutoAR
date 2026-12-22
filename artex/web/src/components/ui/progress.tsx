"use client"

import * as React from "react"
import { Progress as ProgressPrimitive } from "radix-ui"

import { cn } from "@/lib/utils"

function Progress({
  className,
  max: maxProp,
  value: valueProp,
  ...props
}: React.ComponentProps<typeof ProgressPrimitive.Root>) {
  const max = maxProp != null && Number.isFinite(maxProp) && maxProp > 0 ? maxProp : 100
  const value =
    valueProp != null && Number.isFinite(valueProp)
      ? Math.min(max, Math.max(0, valueProp))
      : null
  const percent = value == null ? 0 : (value / max) * 100

  return (
    <ProgressPrimitive.Root
      data-slot="progress"
      max={max}
      value={value}
      className={cn(
        "relative flex h-1 w-full items-center overflow-x-hidden rounded-full bg-muted",
        className
      )}
      {...props}
      aria-valuemin={0}
      aria-valuemax={max}
      aria-valuenow={value ?? undefined}
    >
      <ProgressPrimitive.Indicator
        data-slot="progress-indicator"
        className="size-full flex-1 bg-primary transition-all"
        style={{ transform: `translateX(${percent - 100}%)` }}
      />
    </ProgressPrimitive.Root>
  )
}

export { Progress }
