# frozen_string_literal: true

module Jekyll
  class WritingPages < Generator
    def generate(site)
      per_page = Integer(site.config.fetch('writing_per_page'))
      site.data.fetch('writing').each do |section|
        # Jekyll already sorts each category by date, newest first.
        posts = site.categories.fetch(section.fetch('category'), [])
        posts.each { |post| post.data['writing_section'] = section }
        visible = posts.reject { |post| post.data['hidden'] }
        pinned, normal = visible.partition { |post| post.data['pin'] }
        add_pages(site, section, pinned + normal, per_page)
      end
    end

    private

    def add_pages(site, section, posts, per_page)
      slices = posts.each_slice(per_page).to_a
      slices << [] if slices.empty?
      root = section.fetch('url')
      paths = slices.each_index.map { |i| i.zero? ? root : "#{root}page#{i + 1}/" }

      slices.each_with_index do |slice, index|
        page = PageWithoutAFile.new(site, site.source, paths[index].delete_prefix('/'), 'index.html')
        page.content = ''
        page.data['layout'] = 'home'
        page.data['title'] = section.fetch('title')
        page.data['writing_section'] = section
        page.pager = {
          'page' => index + 1,
          'per_page' => per_page,
          'posts' => slice,
          'total_posts' => posts.size,
          'total_pages' => slices.size,
          'page_paths' => paths,
          'previous_page' => (index if index.positive?),
          'previous_page_path' => (paths[index - 1] if index.positive?),
          'next_page' => (index + 2 if paths[index + 1]),
          'next_page_path' => paths[index + 1]
        }
        site.pages << page
      end
    end
  end
end
