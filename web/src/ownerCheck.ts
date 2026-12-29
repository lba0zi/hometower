import { resolveInitialLang, translate } from "./i18n";

let pending = false;
export function ownerCode(): Promise<string> {
  if (pending)
    return Promise.reject(new Error("An owner check is already pending"));
  const lang = resolveInitialLang();
  return new Promise((resolve) => {
    const dialog = document.createElement("dialog");
    dialog.className = "card owner-check";
    const form = document.createElement("form");
    form.className = "stack";
    form.method = "dialog";
    const label = document.createElement("label");
    label.textContent = translate(lang, "step.title");
    const field = document.createElement("input");
    field.type = "password";
    field.autocomplete = "off";
    field.required = true;
    field.maxLength = 26;
    field.minLength = 26;
    field.className = "input";
    field.autofocus = true;
    label.append(field);
    const hint = document.createElement("p");
    hint.className = "hint";
    hint.textContent = translate(lang, "step.hint");
    const ok = document.createElement("button");
    ok.className = "btn btn-primary";
    ok.textContent = translate(lang, "svc.confirm");
    ok.value = "ok";
    const stop = document.createElement("button");
    stop.className = "btn";
    stop.type = "button";
    stop.textContent = translate(lang, "common.cancel");
    stop.onclick = () => dialog.close();
    form.append(label, hint, ok, stop);
    dialog.append(form);
    document.body.append(dialog);
    dialog.addEventListener(
      "close",
      () => {
        const code = dialog.returnValue === "ok" ? field.value : "";
        field.value = "";
        dialog.remove();
        pending = false;
        resolve(code);
      },
      { once: true },
    );
    dialog.showModal();
    pending = true;
  });
}
