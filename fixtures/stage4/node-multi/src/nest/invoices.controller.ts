import { Controller, Get, Post, Body, Param } from "@nestjs/common";
import { SubscribeMessage, WebSocketGateway } from "@nestjs/websockets";
import { EventPattern } from "@nestjs/microservices";

@Controller("invoices")
export class InvoicesController {
  @Get()
  list() { return []; }
  @Get(":id")
  one(@Param("id") id: string) { return { id }; }
  @Post()
  create(@Body() body: { amount: string }) { return body; }
}

@WebSocketGateway({ namespace: "/live" })
export class LiveGateway {
  @SubscribeMessage("quote")
  quote() { return 1; }
}

export class Events {
  @EventPattern("invoice.paid")
  paid(data: { eventId: string }) { return data; }
}
