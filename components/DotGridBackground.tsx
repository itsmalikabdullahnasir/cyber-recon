// App-wide dot-grid backdrop. Purely decorative and static, so it is painted
// once and costs nothing while scrolling or moving the mouse.
export function DotGridBackground() {
  return (
    <div className="dotgrid" aria-hidden>
      <div className="dotgrid__layer" />
    </div>
  );
}
