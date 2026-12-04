# The drop-in middleware for Rack (Rails, Sinatra, Hanami...) as a gem. Standard library only.
#   gem 'fortres-middleware'                  (once published; until then, in your Gemfile:)
#   gem 'fortres-middleware', git: 'https://github.com/warnerswork788-star/fortres', glob: 'integrations/*.gemspec'
Gem::Specification.new do |s|
  s.name = 'fortres-middleware'
  s.version = '18.0.0'
  s.summary = 'Put Fortress in front of any Rack app: every request is checked before your app sees it.'
  s.authors = ['Fortress contributors']
  s.license = 'Apache-2.0'
  s.homepage = 'https://github.com/warnerswork788-star/fortres'
  s.metadata = { 'source_code_uri' => 'https://github.com/warnerswork788-star/fortres', 'rubygems_mfa_required' => 'true' }
  s.required_ruby_version = '>= 3.0'
  s.files = ['fortress_rack.rb']
  s.require_paths = ['.']
end
