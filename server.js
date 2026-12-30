"use strict";
const app = require("./app");
const port = Number(process.env.PORT || 3301);
app.listen(port, "0.0.0.0", () => console.log(`[API Offline] http://127.0.0.1:${port}`));
