import React, { useMemo, useState } from 'react';
import { BarChart3 } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

function formatShortTime(iso) {
  if (!iso) return '--';
  return new Date(iso).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function CustomPointDot({ cx, cy, index, dataLength, payload }) {
  if (cx === undefined || cy === undefined) return null;
  const isLast = index === dataLength - 1;
  const level = payload?.water_level;
  const displayPct =
    level !== null && level !== undefined && !Number.isNaN(Number(level))
      ? `${Math.round(Number(level))}%`
      : '';

  return (
    <g>
      <circle
        cx={cx}
        cy={cy}
        r={isLast ? 5.5 : 3.5}
        fill={isLast ? '#38bdf8' : '#22d3ee'}
        stroke="#0b1122"
        strokeWidth={2}
      />
      {isLast && displayPct && (
        <g transform={`translate(${cx - 21}, ${Math.max(6, cy - 28)})`}>
          <rect
            x="0"
            y="0"
            width="42"
            height="20"
            rx="6"
            fill="#14234b"
            stroke="#38bdf8"
            strokeWidth="1.2"
          />
          <text
            x="21"
            y="13.5"
            textAnchor="middle"
            fill="#ffffff"
            fontSize="11"
            fontWeight="700"
          >
            {displayPct}
          </text>
        </g>
      )}
    </g>
  );
}

export function LiveDashboardChart({ acceptedReadings }) {
  const [range, setRange] = useState('1h');

  const filteredData = useMemo(() => {
    const now = Date.now();
    const cutoff =
      range === '15m'
        ? now - 15 * 60 * 1000
        : range === '1h'
        ? now - 60 * 60 * 1000
        : 0;

    const list =
      cutoff === 0
        ? acceptedReadings
        : acceptedReadings.filter((r) => new Date(r.recorded_at).getTime() >= cutoff);

    const active = list.length > 0 ? list : acceptedReadings;
    return active.map((r, idx) => ({
      idx,
      time: formatShortTime(r.recorded_at),
      fullTime: new Date(r.recorded_at).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
      water_level: r.water_level,
      device_id: r.device_id,
    }));
  }, [acceptedReadings, range]);

  return (
    <div className="card-panel">
      <div className="card-header" style={{ marginBottom: '8px', flexWrap: 'wrap' }}>
        <h3 className="card-title">
          <BarChart3 size={17} color="#38bdf8" />
          Live Dashboard
        </h3>

        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          <div className="chart-legend-row">
            <span><i style={{ background: '#38bdf8' }} /> Water Level</span>
            <span><i style={{ background: '#a78bfa' }} /> Pump Status</span>
            <span><i style={{ background: '#f59e0b' }} /> Alerts</span>
          </div>

          <select
            aria-label="Chart Time Range"
            className="select"
            style={{ width: 'auto', padding: '4px 10px', fontSize: '0.75rem' }}
            value={range}
            onChange={(e) => setRange(e.target.value)}
          >
            <option value="1h">Last 1 Hour</option>
            <option value="15m">Last 15 Min</option>
            <option value="all">All Accepted</option>
          </select>
        </div>
      </div>

      <div style={{ width: '100%', height: 192 }}>
        <ResponsiveContainer>
          <AreaChart data={filteredData} margin={{ top: 24, right: 24, left: -14, bottom: 0 }}>
            <defs>
              <linearGradient id="hydataTrendFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.34} />
                <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid stroke="rgba(148, 163, 184, 0.1)" vertical={false} />
            <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
            <YAxis
              domain={[0, 100]}
              ticks={[0, 25, 50, 75, 100]}
              tickFormatter={(v) => `${v}%`}
              stroke="#64748b"
              fontSize={11}
              tickLine={false}
              axisLine={false}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: '#0b1022',
                border: '1px solid rgba(56, 189, 248, 0.45)',
                borderRadius: '8px',
                fontSize: '0.78rem',
              }}
              labelFormatter={(_, payload) =>
                payload?.[0]?.payload?.fullTime ? `Time: ${payload[0].payload.fullTime}` : ''
              }
              formatter={(val) => [`${Number(val).toFixed(1)}%`, 'Accepted Level']}
            />
            <Area
              type="monotone"
              dataKey="water_level"
              stroke="#38bdf8"
              strokeWidth={2.5}
              fill="url(#hydataTrendFill)"
              isAnimationActive={false}
              dot={(dotProps) => {
                const { key: _dotKey, ...restDotProps } = dotProps;
                return (
                  <CustomPointDot
                    key={dotProps.index}
                    {...restDotProps}
                    dataLength={filteredData.length}
                  />
                );
              }}
              activeDot={{ r: 5, fill: '#38bdf8', stroke: '#ffffff', strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
