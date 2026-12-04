# frozen_string_literal: true

# Test fixture (puma): a Rack app behind integrations/fortress_rack.rb that relays every request it is allowed to
# see to the echo upstream, so the forward-auth attacks can check what got through. env: ECHO_PORT, FORTRESS_URL
require 'net/http'
require_relative '../../integrations/fortress_rack'

use FortressRack, url: ENV.fetch('FORTRESS_URL'), trusted_proxies: ['127.0.0.1/32']

run(lambda do |env|
  uri = env['REQUEST_URI'] || env['PATH_INFO']
  body = env['rack.input']&.read.to_s
  req = Net::HTTPGenericRequest.new(env['REQUEST_METHOD'], !body.empty?, true, uri)
  %w[accept-encoding user-agent accept].each { |k| req.delete(k) }
  env.each do |k, v|
    next unless v.is_a?(String)

    name = if k.start_with?('HTTP_') then k[5..].downcase.tr('_', '-')
           elsif k == 'CONTENT_TYPE' && !v.empty? then 'content-type'
           end
    req[name] = v if name && !%w[version connection content-length transfer-encoding].include?(name)
  end
  req.body = body unless body.empty?
  res = Net::HTTP.new('127.0.0.1', Integer(ENV.fetch('ECHO_PORT')), nil).start { |h| h.request(req) }
  headers = {}
  res.each_header { |k, v| headers[k] = v unless %w[connection transfer-encoding content-length].include?(k) }
  [res.code.to_i, headers, [res.body.to_s]]
end)
