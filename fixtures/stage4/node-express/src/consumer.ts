import { Kafka } from "kafkajs";

const kafka = new Kafka({ brokers: ["localhost:9092"] });
const consumer = kafka.consumer({ groupId: "orders" });

export async function start() {
  await consumer.subscribe({ topic: "order-events" });
  await consumer.run({
    eachMessage: async ({ message }) => {
      const payload = JSON.parse(String(message.value));
      return payload;
    },
  });
}
