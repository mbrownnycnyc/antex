import { accountsAdapter, dataAdapter, type Me } from "../api";
import { AccountsPanel, DataSafetyPanel } from "../shared/AuthUi";
import { Desc } from "../ui";

export function AdminView({ me }: { me: Me }) {
  // The account list is admin-only on the server; do not request it (a 403 is a console error) for other roles.
  if (me.role !== "admin") return <div className="stack"><Desc title="Accounts">Account management needs the admin role. You are signed in as {me.username} ({me.role}). Viewer reads; operator drafts and operates; approver signs what someone else drafted; admin manages accounts.</Desc></div>;
  return (
    <div className="stack">
      <AccountsPanel me={me} adapter={accountsAdapter} description="Viewer reads; operator drafts and operates; approver signs what someone else drafted; admin manages accounts. Policies and variants always need two different people." />
      <DataSafetyPanel me={me} adapter={dataAdapter} notes="The signing key stays, so the policy history in a backup still verifies. The edge, engine and decoy containers keep running; edges fall back to a plain proxy until a new policy is signed." />
    </div>
  );
}
