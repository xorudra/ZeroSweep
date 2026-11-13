import { QueuesWorkersScreen } from "@/components/admin/queues-workers";

/** Kept so existing links keep working: the same screen, opened on the Workers tab. */
export default function AdminWorkersPage() {
  return <QueuesWorkersScreen initialTab="workers" />;
}
