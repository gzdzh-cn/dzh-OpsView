import { describe, expect, it } from 'vitest'
import { measureIO, type OverviewSample } from './overviewTrend'

describe('overview counter deltas', () => {
  const before: OverviewSample = {
    at: 1000,
    cpu: null,
    memory: null,
    network: { eth0: { bytesSent: 5, bytesRecv: 10 } },
    disk: { sda: { readBytes: 10, writeBytes: 20, readCount: 1, writeCount: 2, readTime: 3, writeTime: 4 } },
  }
  const after: OverviewSample = {
    at: 3500,
    cpu: null,
    memory: null,
    network: { eth0: { bytesSent: 30, bytesRecv: 60 } },
    disk: { sda: { readBytes: 15, writeBytes: 30, readCount: 2, writeCount: 6, readTime: 8, writeTime: 14 } },
  }

  it('uses the measured interval and operation-weighted latency', () => {
    expect(measureIO(before, after, 'network', '')).toMatchObject({ first: 10, second: 20 })
    expect(measureIO(before, after, 'disk', 'sda')).toMatchObject({
      first: 2, second: 4, operations: 2, latency: 3,
    })
  })

  it('omits rates for a first sample, reset, or device set change', () => {
    expect(measureIO(undefined, after, 'network', '')).toEqual({ totals: [30, 60] })
    expect(measureIO(after, { ...before, at: 6000 }, 'network', '')).toEqual({ totals: [5, 10] })
    const changed = { ...after, network: { ...after.network, eth1: { bytesSent: 2, bytesRecv: 3 } } }
    expect(measureIO(before, changed, 'network', '')).toEqual({ totals: [32, 63] })
    expect(measureIO(before, changed, 'network', 'eth0')).toMatchObject({ first: 10 })
    expect(measureIO(before, { ...after, disk: {} }, 'disk', 'sda')).toBeUndefined()
  })

  it('uses the underlying network devices for totals and still supports viewing a software interface', () => {
    const first = { ...before, networkTotals: ['eth0'] }
    const second = {
      ...after,
      network: { ...after.network, bridge0: { bytesSent: 30, bytesRecv: 60 } },
      networkTotals: ['eth0'],
    }
    expect(measureIO(first, second, 'network', '')).toMatchObject({
      first: 10,
      second: 20,
      totals: [30, 60],
    })
    expect(measureIO(first, second, 'network', 'bridge0')).toEqual({ totals: [30, 60] })
    expect(measureIO(first, { ...second, networkTotals: [] }, 'network', '')).toBeUndefined()
  })
})
