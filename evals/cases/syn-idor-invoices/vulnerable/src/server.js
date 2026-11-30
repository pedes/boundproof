const express = require("express");
const invoices = require("./routes/invoices");

const app = express();
app.use(express.json());
app.use("/api", invoices);

app.listen(process.env.PORT || 3000);
