export function projection(context: CanvasRenderingContext2D): (frame: {
  theta: number;
  spin: number;
  weights: number[];
  stopped: boolean;
  scanning: boolean;
  count: number;
  mobile: boolean;
  day: boolean;
  pulse: number;
}) => void;
