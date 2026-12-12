import axios from "axios";
export const listOrders = () => fetch("/api/orders");
export const getOrder = (id: string) => axios.get(`/api/orders/${id}`);
export const legacy = () => fetch("/api/v0/legacy");
