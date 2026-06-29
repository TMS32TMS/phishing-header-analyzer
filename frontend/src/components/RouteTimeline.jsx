/**
 * RouteTimeline Component
 * 
 * Displays the email's journey through the internet, showing each
 * server hop with IP, timestamp, and geolocation data.
 * 
 * Hops are displayed from origin (first sender) to destination
 * (final recipient), giving a chronological view of the email's path.
 */

export default function RouteTimeline({ hops }) {
    if (!hops || hops.length === 0) {
        return (
            <div className="bg-white rounded-lg shadow-md p-6">
                <p className="text-gray-500 text-center">
                    No routing information available
                </p>
            </div>
        );
    }

    return (
        <div className="bg-white rounded-lg shadow-md p-6">
            <h2 className="text-lg font-semibold text-gray-800 mb-4">
                Email Journey ({hops.length} {hops.length === 1 ? 'hop' : 'hops'})
            </h2>
            
            {/* Timeline */}
            <div className="relative">
                {/* Vertical line */}
                <div className="absolute left-5 top-0 bottom-0 w-0.5 bg-blue-200"></div>
                
                <div className="space-y-6">
                    {hops.map((hop, index) => (
                        <div key={hop.hop_number || index} className="relative pl-12">
                            {/* Timeline dot */}
                            <div className={`absolute left-3.5 w-4 h-4 rounded-full border-2 border-white
                                ${index === 0 ? 'bg-green-500' : ''}
                                ${index === hops.length - 1 ? 'bg-blue-500' : ''}
                                ${index > 0 && index < hops.length - 1 ? 'bg-gray-400' : ''}
                                shadow`}
                            ></div>
                            
                            {/* Hop card */}
                            <div className="bg-gray-50 rounded-lg p-4 border border-gray-200">
                                {/* Hop number and type */}
                                <div className="flex items-center justify-between mb-2">
                                    <span className="text-sm font-semibold text-gray-700">
                                        Hop {hop.hop_number || index + 1}
                                        {index === 0 && ' (Origin)'}
                                        {index === hops.length - 1 && ' (Destination)'}
                                    </span>
                                    {hop.protocol && (
                                        <span className="text-xs bg-blue-100 text-blue-700 px-2 py-1 rounded">
                                            {hop.protocol}
                                        </span>
                                    )}
                                </div>
                                
                                {/* Server details */}
                                {hop.from_server && (
                                    <p className="text-sm text-gray-600">
                                        <strong>From:</strong> {hop.from_server}
                                    </p>
                                )}
                                {hop.by_server && (
                                    <p className="text-sm text-gray-600">
                                        <strong>By:</strong> {hop.by_server}
                                    </p>
                                )}
                                {hop.ip_address && (
                                    <p className="text-sm text-gray-600">
                                        <strong>IP:</strong> 
                                        <code className="bg-gray-200 px-1 rounded text-xs ml-1">
                                            {hop.ip_address}
                                        </code>
                                    </p>
                                )}
                                {hop.timestamp && (
                                    <p className="text-sm text-gray-600">
                                        <strong>Time:</strong> {hop.timestamp}
                                    </p>
                                )}
                                
                                {/* Geolocation (if available) */}
                                {hop.geolocation && hop.geolocation.country && (
                                    <div className="mt-2 pt-2 border-t border-gray-200">
                                        <div className="flex items-center text-sm">
                                            <span className="mr-2">📍</span>
                                            <span>
                                                {[
                                                    hop.geolocation.city,
                                                    hop.geolocation.country
                                                ].filter(Boolean).join(', ')}
                                            </span>
                                        </div>
                                        {hop.geolocation.isp && (
                                            <p className="text-xs text-gray-500 mt-1 ml-7">
                                                ISP: {hop.geolocation.isp}
                                            </p>
                                        )}
                                    </div>
                                )}
                            </div>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}