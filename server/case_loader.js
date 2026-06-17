// server/case_loader.js
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CASES_DIR = path.join(process.cwd(), 'cases');   // ← Changed to match your generation folder

export async function listCases() {
  try {
    const cases = [];
    const entries = fs.readdirSync(CASES_DIR, { withFileTypes: true });

    for (const entry of entries) {
      if (entry.isDirectory()) {
        const casePath = path.join(CASES_DIR, entry.name);
        const manifestPath = path.join(casePath, 'manifest.json');
        
        if (fs.existsSync(manifestPath)) {
          const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
          cases.push({
            id: entry.name,
            title: manifest.title || "Untitled Case",
            description: manifest.description || "",
            difficulty: manifest.difficulty || "medium",
            timestamp: manifest.timestamp
          });
        }
      }
    }
    return cases.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
  } catch (e) {
    console.error("Error listing cases:", e);
    return [];
  }
}

export async function loadCase(caseId) {
  try {
    const casePath = path.join(CASES_DIR, caseId);
    const manifestPath = path.join(casePath, 'manifest.json');
    
    if (!fs.existsSync(manifestPath)) {
      throw new Error(`Case ${caseId} not found`);
    }

    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
    
    const logs = {};
    for (const logFile of manifest.logs || []) {
      const logPath = path.join(casePath, logFile);
      if (fs.existsSync(logPath)) {
        logs[logFile] = fs.readFileSync(logPath, 'utf-8');
      }
    }

    return { manifest, logs, casePath };
  } catch (e) {
    console.error("Error loading case:", e);
    throw e;
  }
}