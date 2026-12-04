# frozen_string_literal: true

# Fortress as drop-in Rack middleware (Rails, Sinatra, Hanami, Roda...). Standard library only; copy this file.
#
#   require_relative 'fortress_rack'
#   use FortressRack, url: 'http://127.0.0.1:8000'                       # config.ru: FIRST
#   # Rails: config.middleware.insert_before 0, FortressRack, url: 'http://127.0.0.1:8000'
#
# Run Fortress next to your app with FORWARD_AUTH=nginx TRUSTED_PROXIES=127.0.0.1 (it never needs a public port).
# Every request is described to Fortress (/.fortress/auth) before your app sees it, like nginx's auth_request:
#   allowed       -> your app, with HTTP_X_FORTRESS_VERIFIED / _CRAWLER / _AUTH set by Fortress (never the client's
#                    copies) and REMOTE_ADDR / HTTP_X_FORWARDED_FOR / HTTP_X_REAL_IP set to the real client
#   no session    -> the "Checking your browser" page        refused -> 403 / 429 / ...
#   Fortress down -> 503 (fail closed)
# /.fortress/* is passed to Fortress; /.fortress/auth is never reachable from outside. WebSocket handshakes are
# ordinary requests here, so they are judged too.
#
# Options: url:, trusted_proxies: (CIDRs of your own load balancer/CDN), max_body: (bytes, default 10 MiB),
#          timeout: (seconds, default 5).
require 'ipaddr'
require 'net/http'
require 'stringio'
require 'uri'

class FortressRack
  SEC = '/.fortress/'
  AUTH = '/.fortress/auth'
  SEC_BODY_MAX = 64 * 1024
  RESP_MAX = 2 * 1024 * 1024
  RESP_MAX_HEADERS = 100 # a Fortress answer has a handful; more is a broken answer
  SKIP = %w[x-original-uri x-original-url x-original-method x-forwarded-uri x-forwarded-method x-forwarded-host
            x-forwarded-for x-forwarded-proto x-forwarded-port x-forwarded-prefix x-real-ip forwarded host
            connection keep-alive proxy-connection te trailer transfer-encoding content-length expect
            http2-settings proxy-authorization upgrade version].freeze
  TO_APP_DROP = %w[X_FORTRESS_VERIFIED X_FORTRESS_CRAWLER X_FORTRESS_AUTH X_ORIGINAL_URL X_ORIGINAL_URI
                   X_ORIGINAL_METHOD X_REWRITE_URL X_HTTP_METHOD_OVERRIDE X_HTTP_METHOD X_METHOD_OVERRIDE
                   FORWARDED TRUE_CLIENT_IP X_CLIENT_IP].freeze
  FROM_FORTRESS = %w[x-fortress-verified x-fortress-crawler x-fortress-auth].freeze
  RESP_DROP = %w[connection keep-alive transfer-encoding content-length trailer upgrade].freeze

  class TooLarge < StandardError; end

  def initialize(app, url: 'http://127.0.0.1:8000', trusted_proxies: [], max_body: 10 * 1024 * 1024, timeout: 5)
    @app = app
    @base = URI(url)
    raise ArgumentError, 'fortress: url must be http(s)://host:port' unless %w[http https].include?(@base.scheme) &&
                                                                              @base.host && !@base.userinfo
    @trusted = trusted_proxies.map { |c| IPAddr.new(c.strip) }
    @max = Integer(max_body)
    @timeout = timeout
  end

  def self.addr(s)
    a = IPAddr.new(s.to_s.strip.delete('[]'))
    a.ipv4_mapped? ? a.native : a
  rescue IPAddr::Error, ArgumentError
    nil
  end

  def trusted?(a) = @trusted.any? { |n| n.family == a.family && n.include?(a) }

  # The visitor's address: the peer, or the right-most X-Forwarded-For hop your trusted proxies didn't add.
  def client_ip(peer, xff)
    p = self.class.addr(peer)
    return '127.0.0.1' unless p
    return p.to_s unless trusted?(p)

    ip = p
    xff.to_s.split(',').map(&:strip).reject(&:empty?).reverse_each do |h|
      a = self.class.addr(h)
      break unless a

      ip = a
      break unless trusted?(a)
    end
    ip.to_s
  end

  def self.route(uri)
    raw = uri.split('?', 2).first.to_s
    p = URI.decode_www_form_component(raw.gsub('+', '%2B')) rescue raw
    lp = p.downcase
    return :hidden if lp == AUTH || lp.start_with?("#{AUTH}/")

    p.start_with?(SEC) ? :fortress : nil
  end

  def visitor_headers(env)
    out = {}
    env.each do |k, v|
      next unless v.is_a?(String)

      name = if k.start_with?('HTTP_') then k[5..].downcase.tr('_', '-')
             elsif k == 'CONTENT_TYPE' && !v.empty? then 'content-type'
             end
      next if name.nil? || SKIP.include?(name) || v.match?(/[\r\n\0]/)

      out[name] = v
    end
    out
  end

  def ask(method, path, headers, body = nil)
    http = Net::HTTP.new(@base.host, @base.port, nil)   # nil: never through an HTTP(S)_PROXY from the environment
    http.use_ssl = @base.scheme == 'https'
    http.open_timeout = http.read_timeout = http.write_timeout = @timeout
    http.ignore_eof = false                             # an answer cut off early is an error, not a short body
    req = Net::HTTPGenericRequest.new(method, !body.nil? && !body.empty?, true, path)
    req.delete('accept-encoding')
    req.delete('user-agent')
    req.delete('accept')
    headers.each { |k, v| req[k] = v }
    req.body = body if body && !body.empty?
    res = http.start do |h|
      h.request(req) do |r|
        raise IOError, 'too many headers' if r.to_hash.sum { |_k, vs| vs.size } > RESP_MAX_HEADERS

        cl = r['content-length']
        raise IOError, 'answer too large' if cl && (cl !~ /\A\d{1,18}\z/ || cl.to_i > RESP_MAX)

        buf = +''
        r.read_body do |chunk|
          buf << chunk
          raise IOError, 'answer too large' if buf.bytesize > RESP_MAX
        end
        raise IOError, 'answer cut off' if cl && method != 'HEAD' && r.class.body_permitted? && buf.bytesize != cl.to_i

        r.instance_variable_set(:@fortress_body, buf)
      end
    end
    b = res.instance_variable_get(:@fortress_body).to_s

    [res.code.to_i, res.to_hash, b]
  end

  def reply(status, headers, body)
    h = {}
    headers.each do |k, vs|
      next if RESP_DROP.include?(k.downcase)

      h[k.downcase] = Array(vs).join("\n")    # Rack 3: several values (Set-Cookie) as one, newline-separated
    end
    h['content-length'] = body.bytesize.to_s
    [status, h, [body]]
  end

  def text(status, msg, extra = {})
    reply(status, { 'content-type' => 'text/plain; charset=utf-8', 'cache-control' => 'no-store' }.merge(extra), msg)
  end

  def unavailable = text(503, "Service unavailable.\n", 'retry-after' => '5')
  def too_big = text(413, "Request too large.\n", 'connection' => 'close')

  # Reads at most `max` bytes of the body; puts what it read back for the app.
  def read_body(env, max)
    input = env['rack.input'] or return ''
    data = input.read(max + 1).to_s
    raise TooLarge if data.bytesize > max

    env['rack.input'] = StringIO.new(data)
    env['CONTENT_LENGTH'] = data.bytesize.to_s
    data
  end

  def call(env)
    judge(env) || @app.call(env)        # your app's own errors are yours: only Fortress's decision is guarded below
  end

  # nil when the request may go to your app, else the response to send instead.
  def judge(env)
    h = visitor_headers(env)
    ip = client_ip(env['REMOTE_ADDR'], env['HTTP_X_FORWARDED_FOR'])
    uri = env['REQUEST_URI'] || (env['PATH_INFO'].to_s + (env['QUERY_STRING'].to_s.empty? ? '' : "?#{env['QUERY_STRING']}"))
    uri = "/#{uri}" unless uri.start_with?('/')
    method = env['REQUEST_METHOD']
    where = self.class.route(uri)
    return text(404, "Not found.\n") if where == :hidden

    cl = env['CONTENT_LENGTH']
    cl = nil if cl.to_s.empty?
    limit = where ? SEC_BODY_MAX : @max
    return too_big if cl && (!cl.match?(/\A\d{1,18}\z/) || cl.to_i > limit)

    pass = h.merge('host' => env['HTTP_HOST'].to_s, 'x-forwarded-for' => ip)
    if where == :fortress
      body = read_body(env, SEC_BODY_MAX)
      s, rh, b = ask(method, uri, pass, body)
      return reply(s, rh, b)
    end

    s, rh, = ask('GET', AUTH, pass.merge('x-original-uri' => uri, 'x-original-method' => method))
    if s == 401 # no session yet: the check page, as nginx's error_page does
      ps, ph, pb = ask('GET', "#{SEC}page", pass)
      return reply(ps, ph, pb)
    end
    unless (200..299).cover?(s)
      real = Integer(Array(rh['x-fortress-status']).first || s, exception: false) || 403
      real = 403 if real < 400 || real > 599 || real == 401
      ra = Array(rh['retry-after']).first.to_s
      return text(real, real == 403 ? "Access denied.\n" : "Refused (#{real}).\n",
                  ra.match?(/\A\d+\z/) ? { 'retry-after' => ra } : {})
    end
    read_body(env, @max) if cl.nil? && !%w[GET HEAD].include?(method) # chunked: counted before the app reads it
    TO_APP_DROP.each { |n| env.delete("HTTP_#{n}") }
    env['REMOTE_ADDR'] = env['HTTP_X_FORWARDED_FOR'] = env['HTTP_X_REAL_IP'] = ip
    FROM_FORTRESS.each do |k|
      v = Array(rh[k]).first
      env["HTTP_#{k.upcase.tr('-', '_')}"] = v if v
    end
    nil
  rescue TooLarge
    too_big
  rescue StandardError
    unavailable
  end
end
