declare module "plotly.js-dist-min" {
  export interface PlotlyClickPoint {
    curveNumber: number;
    pointNumber: number;
    pointIndex: number;
    x?: number | string;
    y?: number | string;
    customdata?: unknown;
    text?: string;
    label?: string;
    data?: Record<string, unknown>;
  }

  export interface PlotlyClickEvent {
    points: PlotlyClickPoint[];
  }

  export interface PlotlyHTMLElement extends HTMLDivElement {
    on(event: "plotly_click", handler: (data: PlotlyClickEvent) => void): void;
    removeAllListeners?(event: string): void;
  }

  export type PlotData = Record<string, unknown>;
  export type Layout = Record<string, unknown>;
  export type Config = Record<string, unknown>;

  export const Plots: {
    resize(el: HTMLElement): void;
  };

  export function react(
    el: HTMLElement,
    data: PlotData[],
    layout?: Layout,
    config?: Config
  ): Promise<PlotlyHTMLElement>;

  export function purge(el: HTMLElement): void;
}
