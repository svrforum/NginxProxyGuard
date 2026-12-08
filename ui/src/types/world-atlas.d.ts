// world-atlas ships TopoJSON files and no types. The app imports one of them
// (see WorldMapVisualization) and hands it to react-simple-maps as is.
declare module 'world-atlas/countries-110m.json' {
  const topology: Record<string, unknown>
  export default topology
}
