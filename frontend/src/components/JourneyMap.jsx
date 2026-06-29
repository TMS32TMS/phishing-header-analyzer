/**
 * JourneyMap Component
 * * Renders an interactive world map showing the email's path through
 * the internet. Each hop with geolocation data becomes a marker,
 * connected by lines showing the routing path.
 * * SOC Analyst Context:
 * This visualization reveals geographic anomalies instantly:
 * - Email claiming to be from New York but originating in Lagos
 * - Routing through high-risk countries with no business presence
 * - Unusual detours that suggest compromised routing
 */

import { useMemo } from 'react';
import {
    MapContainer,
    TileLayer,
    Marker,
    Popup,
    Polyline,
    useMap
} from 'react-leaflet';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';

/**
 * Fix for default Leaflet marker icons not loading with bundlers.
 */
import icon from 'leaflet/dist/images/marker-icon.png';
import iconShadow from 'leaflet/dist/images/marker-shadow.png';

const DefaultIcon = L.icon({
    iconUrl: icon,
    shadowUrl: iconShadow,
    iconSize: [25, 41],
    iconAnchor: [12, 41],
    popupAnchor: [1, -34],
});

L.Marker.prototype.options.icon = DefaultIcon;

/**
 * Custom marker icons for different hop types.
 */
const originIcon = new L.Icon({
    iconUrl: 'https://raw.githubusercontent.com/pointhi/leaflet-color-markers/master/img/marker-icon-2x-green.png',
    shadowUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/0.7.7/images/marker-shadow.png',
    iconSize: [25, 41],
    iconAnchor: [12, 41],
    popupAnchor: [1, -34],
    shadowSize: [41, 41]
});

const intermediateIcon = new L.Icon({
    iconUrl: 'https://raw.githubusercontent.com/pointhi/leaflet-color-markers/master/img/marker-icon-2x-blue.png',
    shadowUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/0.7.7/images/marker-shadow.png',
    iconSize: [25, 41],
    iconAnchor: [12, 41],
    popupAnchor: [1, -34],
    shadowSize: [41, 41]
});

const destinationIcon = new L.Icon({
    iconUrl: 'https://raw.githubusercontent.com/pointhi/leaflet-color-markers/master/img/marker-icon-2x-red.png',
    shadowUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/0.7.7/images/marker-shadow.png',
    iconSize: [25, 41],
    iconAnchor: [12, 41],
    popupAnchor: [1, -34],
    shadowSize: [41, 41]
});

const suspiciousIcon = new L.Icon({
    iconUrl: 'https://raw.githubusercontent.com/pointhi/leaflet-color-markers/master/img/marker-icon-2x-orange.png',
    shadowUrl: 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/0.7.7/images/marker-shadow.png',
    iconSize: [25, 41],
    iconAnchor: [12, 41],
    popupAnchor: [1, -34],
    shadowSize: [41, 41]
});

/**
 * MapBoundsUpdater Component
 */
function MapBoundsUpdater({ positions }) {
    const map = useMap();
    
    // We update the map whenever the positions array reference changes
    useMemo(() => {
        if (positions && positions.length > 0) {
            const bounds = L.latLngBounds(positions);
            if (positions.length === 1) {
                map.setView(positions[0], 5);
            } else {
                map.fitBounds(bounds, { 
                    padding: [50, 50], 
                    maxZoom: 12 
                });
            }
        }
    }, [map, positions]);
    
    return null;
}

/**
 * JourneyMap Component
 */
export default function JourneyMap({ hops }) {
    // Derived state calculated via useMemo to avoid cascading renders
    const { mapPositions, routePath } = useMemo(() => {
        if (!hops || hops.length === 0) {
            return { mapPositions: [], routePath: [] };
        }
        
        const positions = [];
        const path = [];
        
        hops.forEach((hop, index) => {
            const geo = hop.geolocation;
            if (geo && geo.latitude && geo.longitude) {
                const position = [geo.latitude, geo.longitude];
                
                positions.push({
                    position,
                    hopNumber: hop.hop_number || index + 1,
                    ip: geo.ip || hop.ip_address,
                    country: geo.country,
                    city: geo.city,
                    isp: geo.isp,
                    asn: geo.asn,
                    isOrigin: index === 0,
                    isDestination: index === hops.length - 1,
                    isSuspicious: geo.is_suspicious || false,
                    fromServer: hop.from_server,
                    byServer: hop.by_server,
                    timestamp: hop.timestamp
                });
                
                path.push(position);
            }
        });
        
        return { mapPositions: positions, routePath: path };
    }, [hops]);
    
    // Fallback UI
    if (mapPositions.length === 0) {
        return (
            <div className="bg-white rounded-lg shadow-md p-6">
                <h2 className="text-lg font-semibold text-gray-800 mb-4">
                    Email Journey Map
                </h2>
                <div className="bg-gray-100 rounded-lg p-12 text-center">
                    <div className="text-4xl mb-3">🗺️</div>
                    <p className="text-gray-500">
                        No geolocation data available for mapping.
                    </p>
                </div>
            </div>
        );
    }
    
    const getIconForHop = (hop) => {
        if (hop.isSuspicious) return suspiciousIcon;
        if (hop.isOrigin) return originIcon;
        if (hop.isDestination) return destinationIcon;
        return intermediateIcon;
    };
    
    const routeColor = mapPositions.some(p => p.isSuspicious) ? '#ff6600' : '#3388ff';
    const defaultCenter = mapPositions.length === 1 ? mapPositions[0].position : [20, 0];
    const defaultZoom = mapPositions.length === 1 ? 5 : 2;
    
    return (
        <div className="bg-white rounded-lg shadow-md p-6">
            <h2 className="text-lg font-semibold text-gray-800 mb-4">
                Email Journey Map
            </h2>
            
            <div className="flex flex-wrap gap-4 mb-4 text-sm">
                <div className="flex items-center">
                    <span className="w-3 h-3 rounded-full bg-green-600 inline-block mr-1"></span>
                    <span className="text-gray-600">Origin</span>
                </div>
                <div className="flex items-center">
                    <span className="w-3 h-3 rounded-full bg-blue-600 inline-block mr-1"></span>
                    <span className="text-gray-600">Intermediate Hop</span>
                </div>
                <div className="flex items-center">
                    <span className="w-3 h-3 rounded-full bg-red-600 inline-block mr-1"></span>
                    <span className="text-gray-600">Destination</span>
                </div>
                <div className="flex items-center">
                    <span className="w-3 h-3 rounded-full bg-orange-600 inline-block mr-1"></span>
                    <span className="text-gray-600">Suspicious</span>
                </div>
            </div>
            
            <div className="rounded-lg overflow-hidden border border-gray-200" style={{ height: '500px' }}>
                {/* Key prop ensures the map resets correctly when hops data changes */}
                <MapContainer
                    key={JSON.stringify(hops)} 
                    center={defaultCenter}
                    zoom={defaultZoom}
                    style={{ height: '100%', width: '100%' }}
                    scrollWheelZoom={true}
                >
                    <TileLayer
                        attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
                        url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
                    />
                    
                    <MapBoundsUpdater positions={mapPositions.map(p => p.position)} />
                    
                    {routePath.length > 1 && (
                        <Polyline
                            positions={routePath}
                            pathOptions={{
                                color: routeColor,
                                weight: 3,
                                opacity: 0.7,
                                dashArray: '10, 5',
                            }}
                        />
                    )}
                    
                    {mapPositions.map((hop, index) => (
                        <Marker
                            key={`${hop.hopNumber}-${index}`}
                            position={hop.position}
                            icon={getIconForHop(hop)}
                        >
                            <Popup>
                                <div className="text-sm" style={{ minWidth: '200px' }}>
                                    <h3 className="font-semibold text-gray-800 mb-2">
                                        {hop.isOrigin && '🟢 Origin Hop'}
                                        {hop.isDestination && '🔴 Destination Hop'}
                                        {!hop.isOrigin && !hop.isDestination && '🔵 Hop ' + hop.hopNumber}
                                        {hop.isSuspicious && ' ⚠️'}
                                    </h3>
                                    
                                    {hop.city && hop.country && (
                                        <p className="text-gray-700 mb-1">📍 {hop.city}, {hop.country}</p>
                                    )}
                                    {hop.ip && (
                                        <p className="text-gray-600 mb-1"><strong>IP:</strong> <code className="bg-gray-100 px-1 rounded text-xs">{hop.ip}</code></p>
                                    )}
                                    {hop.isp && (<p className="text-gray-600 mb-1"><strong>ISP:</strong> {hop.isp}</p>)}
                                    {hop.asn && (<p className="text-gray-600 mb-1"><strong>ASN:</strong> {hop.asn}</p>)}
                                    {hop.fromServer && (<p className="text-gray-600 mb-1"><strong>From:</strong> {hop.fromServer}</p>)}
                                    {hop.byServer && (<p className="text-gray-600 mb-1"><strong>By:</strong> {hop.byServer}</p>)}
                                    
                                    {hop.isSuspicious && (
                                        <div className="mt-2 p-2 bg-orange-50 border border-orange-200 rounded">
                                            <p className="text-xs text-orange-700 font-medium">⚠️ Suspicious Location</p>
                                            <p className="text-xs text-orange-600">This IP is in a high-risk region for phishing.</p>
                                        </div>
                                    )}
                                </div>
                            </Popup>
                        </Marker>
                    ))}
                </MapContainer>
            </div>
            
            <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="bg-blue-50 rounded-lg p-3 text-center">
                    <p className="text-2xl font-bold text-blue-700">{mapPositions.length}</p>
                    <p className="text-xs text-blue-600">Hops Mapped</p>
                </div>
                <div className="bg-green-50 rounded-lg p-3 text-center">
                    <p className="text-2xl font-bold text-green-700">
                        {new Set(mapPositions.map(p => p.country).filter(Boolean)).size}
                    </p>
                    <p className="text-xs text-green-600">Countries Traversed</p>
                </div>
                <div className="bg-purple-50 rounded-lg p-3 text-center">
                    <p className="text-2xl font-bold text-purple-700">
                        {new Set(mapPositions.map(p => p.isp).filter(Boolean)).size}
                    </p>
                    <p className="text-xs text-purple-600">Unique ISPs</p>
                </div>
                <div className={`rounded-lg p-3 text-center ${mapPositions.some(p => p.isSuspicious) ? 'bg-orange-50' : 'bg-gray-50'}`}>
                    <p className={`text-2xl font-bold ${mapPositions.some(p => p.isSuspicious) ? 'text-orange-700' : 'text-gray-700'}`}>
                        {mapPositions.filter(p => p.isSuspicious).length}
                    </p>
                    <p className={`text-xs ${mapPositions.some(p => p.isSuspicious) ? 'text-orange-600' : 'text-gray-600'}`}>
                        Suspicious Hops
                    </p>
                </div>
            </div>
        </div>
    );
}