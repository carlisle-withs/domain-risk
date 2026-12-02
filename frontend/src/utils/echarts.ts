import { BarChart, EffectScatterChart, GraphChart, LineChart, MapChart, PieChart } from "echarts/charts";
import {
  GeoComponent,
  GraphicComponent,
  GridComponent,
  LegendComponent,
  LegendScrollComponent,
  TitleComponent,
  TooltipComponent
} from "echarts/components";
import { getMap, graphic, init, registerMap, use, type ECharts } from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";

use([
  BarChart,
  EffectScatterChart,
  GraphChart,
  LineChart,
  MapChart,
  PieChart,
  GeoComponent,
  GraphicComponent,
  GridComponent,
  LegendComponent,
  LegendScrollComponent,
  TitleComponent,
  TooltipComponent,
  CanvasRenderer
]);

export { getMap, graphic, init, registerMap };
export type { ECharts };
