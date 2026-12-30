const express = require('express');
const users = require('./routes/users');
const safe = require('./routes/safe');

const app = express();
app.use('/users', users);
app.use('/safe', safe);
app.listen(3000);
