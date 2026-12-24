type Page<T> = { data: T[] | null; error: { message: string } | null };

/**
 * Every row of a query. The API returns at most 1,000 rows per request, so a
 * plain select silently leaves the rest out. The query needs a stable order.
 */
export async function selectAll<T>(page: (from: number, to: number) => PromiseLike<Page<T>>): Promise<T[]> {
  const rows: T[] = [];
  for (let from = 0; ; from += 1000) {
    const { data, error } = await page(from, from + 999);
    if (error) throw new Error(error.message);
    rows.push(...(data ?? []));
    if ((data?.length ?? 0) < 1000) return rows;
  }
}
