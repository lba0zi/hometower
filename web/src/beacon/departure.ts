// Only explicit view switches may defer navigation. Device actions, approvals
// and the emergency stop never pass through this handler.
type Departure = (commit: () => void) => void;
export const departures = new WeakMap<Element, Departure>();

export function changeView(button: HTMLElement, commit: () => void) {
  const shell = button.closest(".shell");
  const leave = shell && departures.get(shell);
  if (leave) leave(commit);
  else commit();
}
