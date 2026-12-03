import { Router, Request, Response } from 'express';
import { db } from '../db/database';
import { authenticateUser } from '../middleware/user-auth';

export const overviewRouter = Router();
overviewRouter.use(authenticateUser);

/**
 * Platform health score, reliability index & real-time metrics
 */
overviewRouter.get('/', async (req: Request, res: Response) => {
  const systemId = req.query.systemId as string;
  const overview = await db.getSystemHealthOverview(systemId);
  res.json(overview);
});
