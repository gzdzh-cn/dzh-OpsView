export type Counters = Record<string, Record<string, number>>

export interface OverviewSample {
  at: number
  cpu: number | null
  memory: number | null
  network: Counters
  networkTotals?: string[]
  disk: Counters
}

const fields = {
  network: ['bytesSent', 'bytesRecv'],
  disk: ['readBytes', 'writeBytes', 'readCount', 'writeCount', 'readTime', 'writeTime'],
} as const

export function measureIO(
  previous: OverviewSample | undefined,
  current: OverviewSample,
  kind: keyof typeof fields,
  device: string,
) {
  const counters = current[kind]
  const names = device
    ? [device]
    : (kind === 'network' && current.networkTotals) || Object.keys(counters)
  if (!names.length || names.some((name) => !Object.hasOwn(counters, name))) return undefined
  const totals = fields[kind].map((key) =>
    names.reduce((sum, name) => sum + counters[name][key], 0),
  )
  const seconds = previous ? (current.at - previous.at) / 1000 : 0
  const previousNames =
    previous && ((kind === 'network' && previous.networkTotals) || Object.keys(previous[kind]))
  if (
    !previous ||
    seconds <= 0 ||
    (!device &&
      (!previousNames ||
        previousNames.length !== names.length ||
        names.some((name) => !previousNames.includes(name)))) ||
    names.some((name) => !Object.hasOwn(previous[kind], name))
  ) {
    return { totals }
  }
  const deltas = fields[kind].map((key) =>
    names.map((name) => counters[name][key] - previous[kind][name][key]),
  )
  if (deltas.some((values) => values.some((value) => !Number.isFinite(value) || value < 0))) {
    return { totals }
  }
  const [first, second, reads = 0, writes = 0, readMS = 0, writeMS = 0] = deltas.map((values) =>
    values.reduce((sum, value) => sum + value, 0),
  )
  const operations = reads + writes
  return {
    totals,
    first: first / seconds,
    second: second / seconds,
    operations: operations / seconds,
    latency: operations > 0 ? (readMS + writeMS) / operations : undefined,
  }
}
