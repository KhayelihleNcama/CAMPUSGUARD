-- CAMPUSGUARD Starter Reference Seed Data
INSERT INTO campuses (name, code) VALUES
    ('Steve Biko Campus', 'SBC'),
    ('ML Sultan Campus', 'MLS'),
    ('Ritson Campus', 'RIT')
ON CONFLICT (code) DO NOTHING;

INSERT INTO zones (campus_id, name, description)
SELECT campus_id, zone_name, zone_desc
FROM campuses c
CROSS JOIN (VALUES
    ('Zone A - Central & Library', 'Main walkways, library surrounds, and central courtyards'),
    ('Zone B - Gates & Perimeter', 'Entry gates, taxi drop-offs, and outer boundary fences'),
    ('Zone C - Labs & Residences', 'Computer labs, lecture blocks, and nearby student residences')
) AS z(zone_name, zone_desc)
WHERE c.code = 'SBC'
ON CONFLICT (campus_id, name) DO NOTHING;

INSERT INTO incident_categories (name, default_urgency) VALUES
    ('Suspicious Activity', 'MEDIUM'),
    ('Theft / Pickpocketing', 'MEDIUM'),
    ('Harassment / Intimidation', 'HIGH'),
    ('Assault / Physical Threat', 'CRITICAL'),
    ('Infrastructure / Lighting Hazard', 'LOW')
ON CONFLICT (name) DO NOTHING;
