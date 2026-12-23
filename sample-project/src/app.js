const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const { exec } = require('child_process');

const app = express();

app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.query.id);
});

app.get('/render', (req, res) => {
  element.innerHTML = req.query.html;
});

app.get('/run', (req, res) => {
  exec("ls -la " + req.query.dir);
});

app.get('/calc', (req, res) => {
  eval(req.query.expr);
});

app.get('/hash', (req, res) => {
  const hash = crypto.createHash('md5').update(req.query.data).digest('hex');
  res.send(hash);
});

app.get('/fetch', (req, res) => {
  fetch(req.query.url);
});

app.get('/file', (req, res) => {
  fs.readFileSync(req.query.file);
});

app.get('/pollute', (req, res) => {
  obj['__proto__'].polluted = true;
});

app.get('/otp', (req, res) => {
  const otp = Math.random();
  res.send(String(otp));
});

app.get('/session', (req, res) => {
  res.cookie('session', req.query.token, { secure: false });
});

const legacyUrl = "http://insecure-api.internal/v1";
const legacyHost = "192.168.1.100";
