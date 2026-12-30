import { useEffect, useRef } from "react";
import Plotly, {
  type Config,
  type Layout,
  type PlotData,
  type PlotlyClickPoint,
  type PlotlyHTMLElement
} from "plotly.js-dist-min";
import { localizeFigure } from "./shared/localTime";
import { FONT_MONO, rgba, tok } from "./charts";

interface PlotlyChartProps {
  data: PlotData[];
  layout?: Layout;
  config?: Config;
  height?: number;
  onClickPoint?: (point: PlotlyClickPoint) => void;
}

// Themed from the CSS tokens at render time (see charts.ts).
const defaultLayout = (): Layout => ({
  paper_bgcolor: "rgba(0,0,0,0)",
  plot_bgcolor: rgba(tok("--bg-canvas"), 0.55),
  font: {
    family: '"Inter", "Segoe UI", system-ui, sans-serif',
    color: tok("--text-secondary"),
    size: 12
  },
  margin: { l: 28, r: 28, t: 28, b: 28 },
  hoverlabel: {
    bgcolor: tok("--bg-elevated"),
    bordercolor: tok("--accent-primary"),
    font: {
      family: FONT_MONO,
      color: tok("--text-primary"),
      size: 12
    }
  }
});

export function PlotlyChart({
  data,
  layout,
  config,
  height = 460,
  onClickPoint
}: PlotlyChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const clickHandlerRef = useRef(onClickPoint);
  clickHandlerRef.current = onClickPoint;

  useEffect(() => {
    const el = containerRef.current as PlotlyHTMLElement | null;
    if (!el) {
      return;
    }

    let cancelled = false;
    const mergedLayout: Layout = {
      ...defaultLayout(),
      ...(layout ?? {}),
      height
    };
    const mergedConfig: Config = {
      displayModeBar: false,
      responsive: true,
      ...(config ?? {})
    };

    // Browser-local time on every date axis (shared/localTime.ts; Plotly itself would draw UTC).
    const fig = localizeFigure(data, mergedLayout);
    void Plotly.react(el, fig.data, fig.layout, mergedConfig).then((gd) => {
      if (cancelled) {
        return;
      }
      gd.removeAllListeners?.("plotly_click");
      gd.on("plotly_click", (evt) => {
        if (evt.points && evt.points.length > 0 && clickHandlerRef.current) {
          clickHandlerRef.current(evt.points[0]);
        }
      });
    });

    return () => {
      cancelled = true;
    };
  }, [data, layout, config, height]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) {
      return;
    }
    const observer = new ResizeObserver(() => {
      try {
        Plotly.Plots.resize(el);
      } catch {
        // Ignore resize before first render completes
      }
    });
    observer.observe(el);

    return () => {
      observer.disconnect();
      try {
        Plotly.purge(el);
      } catch {
        // Ignore purge errors on unmount
      }
    };
  }, []);

  return (
    <div
      ref={containerRef}
      className="plotly-host"
      style={{ width: "100%", height: `${height}px` }}
    />
  );
}
