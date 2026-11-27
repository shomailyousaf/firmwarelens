// One switch for the whole frontend.
//
// true   Preview mode. No server is needed: js/demo.js answers every request
//        from the sample data in js/demo-data.js. Sign in as admin, analyst or
//        viewer with any password. Nothing leaves the browser.
// false  The pages call the real backend under /api (see js/api.js).
//
// Set this to false when the backend is connected. Preview mode is for looking
// at the pages only: its sign-in is not real and it protects nothing.
export const DEMO_MODE = true;
