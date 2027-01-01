import { useEffect, useMemo, useRef, useState } from "react";
import L from "leaflet";
import "leaflet/dist/leaflet.css";

const OPENSTREETMAP_TILE_URL = "https://tile.openstreetmap.org/{z}/{x}/{y}.png";

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function curvedPoints(source, destination) {
  const start = [Number(source[0]), Number(source[1])];
  const end = [Number(destination[0]), Number(destination[1])];
  if (!start.every(Number.isFinite) || !end.every(Number.isFinite)) return [];

  const midpoint = [(start[0] + end[0]) / 2, (start[1] + end[1]) / 2];
  const longitudeSpan = Math.abs(end[1] - start[1]);
  const latitudeOffset = Math.min(12, 3 + longitudeSpan / 15);
  const control = [midpoint[0] + latitudeOffset, midpoint[1]];

  const points = [];
  for (let index = 0; index <= 24; index += 1) {
    const t = index / 24;
    const inverse = 1 - t;
    points.push([
      inverse * inverse * start[0] + 2 * inverse * t * control[0] + t * t * end[0],
      inverse * inverse * start[1] + 2 * inverse * t * control[1] + t * t * end[1]
    ]);
  }
  return points;
}

function clusterMarkers(markers) {
  const clusters = [];
  markers.forEach(marker => {
    const latitude = Number(marker.latitude);
    const longitude = Number(marker.longitude);
    if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return;

    const existing = clusters.find(cluster =>
      Math.abs(cluster.latitude - latitude) < 2.5 &&
      Math.abs(cluster.longitude - longitude) < 2.5
    );

    if (existing) {
      existing.count += Number(marker.count || 1);
      existing.attack_count += Number(marker.attack_count || 0);
      existing.normal_count += Number(marker.normal_count || 0);
      existing.markers.push(marker);
    } else {
      clusters.push({
        ...marker,
        latitude,
        longitude,
        count: Number(marker.count || 1),
        attack_count: Number(marker.attack_count || 0),
        normal_count: Number(marker.normal_count || 0),
        markers: [marker]
      });
    }
  });
  return clusters;
}

export default function LeafletThreatMap({ result }) {
  const containerRef = useRef(null);
  const mapRef = useRef(null);
  const layersRef = useRef(null);
  const [tileError, setTileError] = useState(false);

  const markers = useMemo(() => Array.isArray(result?.markers)
    ? result.markers.filter(marker =>
      Number.isFinite(Number(marker.latitude)) && Number.isFinite(Number(marker.longitude)))
    : [], [result]);

  const connections = useMemo(() => Array.isArray(result?.connections)
    ? result.connections.filter(connection =>
      Number.isFinite(Number(connection.source_latitude)) &&
      Number.isFinite(Number(connection.source_longitude)) &&
      Number.isFinite(Number(connection.destination_latitude)) &&
      Number.isFinite(Number(connection.destination_longitude)))
    : [], [result]);

  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = L.map(containerRef.current, {
      center: [20, 0],
      zoom: 2,
      minZoom: 2,
      maxZoom: 10,
      scrollWheelZoom: true,
      zoomControl: true
    });

    const tileLayer = L.tileLayer(OPENSTREETMAP_TILE_URL, {
      attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
      maxZoom: 20
    });

    tileLayer.on("tileerror", () => setTileError(true));
    tileLayer.on("tileload", () => setTileError(false));
    tileLayer.addTo(map);

    layersRef.current = L.layerGroup().addTo(map);
    mapRef.current = map;

    return () => {
      map.remove();
      mapRef.current = null;
      layersRef.current = null;
    };
  }, []);

  useEffect(() => {
    const map = mapRef.current;
    const layerGroup = layersRef.current;
    if (!map || !layerGroup) return;

    layerGroup.clearLayers();
    const points = [];

    connections.forEach(connection => {
      const source = [Number(connection.source_latitude), Number(connection.source_longitude)];
      const destination = [Number(connection.destination_latitude), Number(connection.destination_longitude)];
      if (!source.every(Number.isFinite) || !destination.every(Number.isFinite)) return;

      const attack = connection.classification === "Attack";
      const curve = curvedPoints(source, destination);
      if (curve.length) {
        const line = L.polyline(curve, {
          color: attack ? "#ef4444" : "#14b8a6",
          weight: 2,
          opacity: 0.72,
          dashArray: attack ? "6 5" : undefined,
          lineCap: "round"
        }).bindPopup(`
          <div class="leaflet-popup-content">
            <strong>${attack ? "Attack connection" : "Normal connection"}</strong>
            <span>${connection.source_ip || "—"} → ${connection.destination_ip || "—"}</span>
            ${connection.attack_family ? `<span>Family: ${connection.attack_family}</span>` : ""}
            <span>${formatTimestamp(connection.timestamp)}</span>
          </div>
        `);
        line.addTo(layerGroup);
      }

      points.push(source, destination);
    });

    clusterMarkers(markers).forEach(marker => {
      const attack = marker.attack_count > 0;
      const radius = Math.min(14, 6 + Math.sqrt(marker.count || 1));
      const circle = L.circleMarker([marker.latitude, marker.longitude], {
        radius,
        color: "#ffffff",
        weight: 1,
        fillColor: attack ? "#ef4444" : "#14b8a6",
        fillOpacity: 0.92
      });

      const familyText = Object.entries(marker.attack_families || {})
        .map(([family, count]) => `<span>${family}: ${count}</span>`)
        .join("");
      const ipText = (marker.ip_addresses || [])
        .map(ip => `<span>IP: ${ip}</span>`)
        .join("");
      const recordText = (marker.records || []).slice(0, 3)
        .map(record => `<span>${record.classification || "—"} · ${formatTimestamp(record.timestamp)}</span>`)
        .join("");

      circle.bindPopup(`
        <div class="leaflet-popup-content">
          <strong>${marker.city || marker.country || "Network location"}</strong>
          ${marker.region ? `<span>${marker.region}, ${marker.country_code || ""}</span>` : ""}
          <span>${marker.count} detections · ${marker.attack_count} attacks · ${marker.normal_count} normal</span>
          ${ipText}${familyText}${recordText}
        </div>
      `);
      circle.addTo(layerGroup);
      points.push([marker.latitude, marker.longitude]);
    });

    if (points.length) {
      map.fitBounds(points, { padding: [45, 45], maxZoom: 5 });
    } else {
      map.setView([20, 0], 2);
    }
  }, [markers, connections]);

  return (
    <div className="leaflet-threat-map-wrap">
      <div ref={containerRef} className="leaflet-threat-map" />
      {tileError && (
        <div className="leaflet-map-error">Dark map tiles are unavailable. No fake locations or routes are shown.</div>
      )}
    </div>
  );
}
