import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./styles.css";
import "./motion.css";
import "./station.css";
import "./beacon/beacon.css";
import "./beacon/readout.css";
import "./sweep.css";
import "./connections.css";

const container = document.getElementById("root");
if (container === null) {
  throw new Error("the root container is missing");
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
