// server/routes/cases.js
import express from 'express';
import { listCases, loadCase } from '../case_loader.js';

const router = express.Router();

router.get('/cases', async (req, res) => {
  const cases = await listCases();
  res.json(cases);
});

router.get('/cases/:caseId', async (req, res) => {
  try {
    const data = await loadCase(req.params.caseId);
    res.json(data);
  } catch (err) {
    res.status(404).json({ error: err.message });
  }
});

export default router;