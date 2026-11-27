// Sign-in page.
import { api, ApiError, safeNext } from "./api.js";
import { ensureStyles, showMessage } from "./ui.js";

ensureStyles();

const next = safeNext(new URLSearchParams(location.search).get("next"));
const form = document.getElementById("login-form");
const message = document.getElementById("message");
const button = document.getElementById("submit");

// Already signed in? Go straight to the app.
api.me({ redirect: false }).then(() => location.replace(next)).catch(() => {
  if (new URLSearchParams(location.search).has("next")) {
    showMessage(message, "secondary", "Sign in to continue.");
  }
  document.getElementById("username").focus();
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const username = form.username.value.trim();
  const password = form.password.value;
  if (!username || !password) {
    showMessage(message, "danger", "Enter your username and password.");
    return;
  }
  button.disabled = true;
  button.textContent = "Signing in";
  try {
    await api.login(username, password);
    location.replace(next);
  } catch (error) {
    form.password.value = "";
    if (error instanceof ApiError) showMessage(message, "danger", error.message, error.code);
    else showMessage(message, "danger", "Sign-in failed. Try again.");
    form.password.focus();
  } finally {
    button.disabled = false;
    button.textContent = "Sign in";
  }
});
