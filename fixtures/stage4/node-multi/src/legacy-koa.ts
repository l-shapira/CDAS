import Koa from "koa";
const k = new Koa();
k.use(async (ctx: any) => { ctx.body = "hi"; });
export default k;
