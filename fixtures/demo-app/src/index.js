import express from 'express';
import { get } from 'lodash';

const app = express();

app.use(express.urlencoded({ extended: true }));

app.get('/', (_req, res) => {
  res.json({ value: get({ a: 1 }, 'a') });
});

app.listen(3000);
