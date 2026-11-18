"use client";

import { useState } from "react";
import { Chips } from "./commercial-bits";
import { SCAN_GATED_FEATURES } from "./commercial-info";
import { humanize } from "./format";
import { Button, Card, CardHead, Mono, Pill, Src, TableWrap, Td, Th } from "./primitives";
import { EmptyBlock, Section, Skeleton } from "./states";
import type { FeatureRow } from "./types";
import { useAdminData } from "./use-admin-data";

type Filter = "ALL" | "CHECKED" | "UNCHECKED";

/**
 * The feature registry, read-only. It declares what exists, what each feature
 * depends on, and how it is meant to be metered and enforced. The "checked"
 * column is a different thing: it is what the API actually refuses today.
 */
export function FeaturesPanel() {
  const list = useAdminData<{ items: FeatureRow[] }>("/platform/features");
  const [filter, setFilter] = useState<Filter>("ALL");

  return (
    <Card padded={false} labelledBy="h-features">
      <CardHead
        className="p-5 pb-4"
        id="h-features"
        title="Feature registry"
        sub="Every feature a plan can switch on. The registry is code, not data: it changes with a release, not from this page."
        right={<><Src>GET /platform/features</Src><Button variant="ghost" onClick={list.reload} disabled={list.state.status === "loading"}>Refresh</Button></>}
      />
      <Section state={list.state} bare inset onRetry={list.reload} loading={<Skeleton className="h-[260px]" />}>
        {({ items }) => {
          if (items.length === 0) {
            return <div className="px-5 pb-5"><EmptyBlock title="The registry is empty" action={<Button onClick={list.reload}>Check again</Button>}>The API returned no features.</EmptyBlock></div>;
          }
          const checked = items.filter((f) => SCAN_GATED_FEATURES.has(f.key));
          const rows = filter === "ALL" ? items : filter === "CHECKED" ? checked : items.filter((f) => !SCAN_GATED_FEATURES.has(f.key));
          return (
            <>
              <div className="px-5 pb-4">
                <Chips
                  label="Filter features"
                  value={filter}
                  onChange={setFilter}
                  options={[
                    { key: "ALL", label: "All", count: items.length },
                    { key: "CHECKED", label: "Checked at scan start", count: checked.length },
                    { key: "UNCHECKED", label: "Not checked", count: items.length - checked.length },
                  ]}
                />
              </div>
              <TableWrap label="Feature registry" minWidth={820}>
                <thead><tr><Th>Feature</Th><Th>Depends on</Th><Th>Metering</Th><Th>Declared enforcement</Th><Th>Checked today</Th></tr></thead>
                <tbody>
                  {rows.map((f) => (
                    <tr key={f.key}>
                      <Td>
                        <span className="block font-medium text-zs-text">{f.displayName}</span>
                        <Mono className="text-zs-dim">{f.key}</Mono>
                      </Td>
                      <Td>
                        {f.productDependency ? <Mono className="text-zs-text">{f.productDependency}</Mono> : <span className="text-zs-dim">None</span>}
                        {f.technicalDependency ? <span className="block text-xs text-zs-dim">{f.technicalDependency}</span> : null}
                      </Td>
                      <Td>{humanize(f.meteringStrategy)}</Td>
                      <Td>{humanize(f.enforcementStrategy)}</Td>
                      <Td>{SCAN_GATED_FEATURES.has(f.key) ? <Pill tone="ok">At scan start</Pill> : <span className="text-zs-dim">Not checked</span>}</Td>
                    </tr>
                  ))}
                </tbody>
              </TableWrap>
              <p className="px-5 pb-5 pt-3 text-xs leading-relaxed text-zs-dim">
                The API refuses work for a missing feature only at scan start, and only for the {SCAN_GATED_FEATURES.size} features a scan profile can request.
                The tenant capability list reports the others, but nothing blocks them. A feature’s product dependency is declared here but not enforced:
                switching a feature on does not switch on what it depends on.
              </p>
            </>
          );
        }}
      </Section>
    </Card>
  );
}
