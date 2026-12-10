// Minimal Deno / Supabase declarations so plain `tsc` can type-check the edge
// function on a machine without Deno. Only what check-domain uses.
declare namespace Deno {
  function resolveDns(query: string, type: "MX", options?: unknown): Promise<{ preference: number; exchange: string }[]>;
  function resolveDns(query: string, type: "TXT", options?: unknown): Promise<string[][]>;
  function resolveDns(query: string, type: "A" | "AAAA" | "NS", options?: unknown): Promise<string[]>;
  function serve(handler: (req: Request) => Response | Promise<Response>): void;
  namespace env {
    function get(key: string): string | undefined;
  }
}
declare module "jsr:@supabase/functions-js/edge-runtime.d.ts" {}
declare module "npm:@supabase/supabase-js@2.45.4" {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  export const createClient: any;
}
