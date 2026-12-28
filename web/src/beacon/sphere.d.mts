export function projection(context: CanvasRenderingContext2D): (frame: {
  theta: number;
  spin: number;
  weights: number[];
  stopped: boolean;
  sweep: number;
  count: number;
  mobile: boolean;
  day: boolean;
  pulse: number;
}) => void;
