'use strict';
const express = require('express');
const { buildCorpus } = require('./corpus.js');

const app = express();
app.use(express.json({ limit: '25mb' }));

app.post('/build-corpus', (req, res) => {
  let result;
  try {
    result = buildCorpus(req.body);
  } catch (e) {
    return res.status(400).json({ error: 'INVALID_INPUT' });
  }
  if (result.httpError) {
    return res.status(400).json({ error: 'INVALID_INPUT' });
  }
  res.status(200).json(result.response);
});

// Malformed JSON body -> also treat as invalid input
app.use((err, req, res, next) => {
  if (err) {
    return res.status(400).json({ error: 'INVALID_INPUT' });
  }
  next();
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`build-corpus service listening on port ${PORT}`);
});

module.exports = app;
