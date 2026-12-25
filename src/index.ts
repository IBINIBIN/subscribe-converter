import { Hono } from "hono";
import { handleSub } from "./api/sub";
import { toErrorResponse } from "./api/errors";

export const app = new Hono().get("/sub", async (c) => {
  try {
    return await handleSub(new URL(c.req.url), c.req.header("user-agent") ?? null);
  } catch (err) {
    return toErrorResponse(err);
  }
});

export default app;
